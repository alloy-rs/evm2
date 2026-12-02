//! Builtin functions

use crate::tracing::{
    js::bindings::{to_int64, type_error},
    types::CallKind,
};
use alloc::{borrow::Cow, format, rc::Rc, vec::Vec};
use alloy_primitives::{Address, B256, FixedBytes, U256, hex};
use boa_engine::{
    Context, JsArgs, JsBigInt, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue,
    NativeFunction, Source,
    builtins::{
        array_buffer::ArrayBuffer,
        typed_array::{TypedArray, TypedArrayKind},
    },
    js_string,
    object::{
        FunctionObjectBuilder,
        builtins::{AlignedVec, JsArray, JsArrayBuffer, JsTypedArray, JsUint8Array},
    },
    property::{Attribute, PropertyDescriptor},
};
use boa_gc::{Finalize, Gc, GcRefCell, Trace, empty_trace};
use core::{borrow::Borrow, cell::RefCell};
use evm2::evm::PrewarmSet;

/// Maximum nesting depth of `JSON.stringify` output: the deepest nesting `serde_json`
/// parses.
const MAX_RESULT_DEPTH: usize = 127;

/// Converts the given `JsValue` to a `serde_json::Value`.
///
/// This uses the global `JSON.stringify`, which [`register_builtins`] bounds to
/// [`MAX_RESULT_DEPTH`].
///
/// We use `JSON.stringify` so that `toJSON` properties are used when converting the value to JSON,
/// this ensures the `bigint` is serialized properly.
pub(crate) fn to_serde_value(val: JsValue, ctx: &mut Context) -> JsResult<serde_json::Value> {
    let json = json_stringify(val, ctx)?;
    let json = json.to_std_string().map_err(|err| {
        JsError::from_native(
            JsNativeError::error().with_message(format!("failed to convert JSON to string: {err}")),
        )
    })?;
    serde_json::from_str(&json).map_err(|err| {
        JsError::from_native(
            JsNativeError::error().with_message(format!("failed to parse JSON: {err}")),
        )
    })
}

/// Attempts to use the global `JSON` object to stringify the given value.
pub(crate) fn json_stringify(val: JsValue, ctx: &mut Context) -> JsResult<JsString> {
    let json = ctx.global_object().get(js_string!("JSON"), ctx)?;
    let json_obj = json.as_object().ok_or_else(|| {
        JsError::from_native(JsNativeError::typ().with_message("JSON is not an object"))
    })?;

    let stringify = json_obj.get(js_string!("stringify"), ctx)?;

    let stringify = stringify.as_callable().ok_or_else(|| {
        JsError::from_native(JsNativeError::typ().with_message("JSON.stringify is not callable"))
    })?;
    let res = stringify.call(&json, &[val], ctx)?;
    res.to_string(ctx)
}

/// Replaces the global `JSON.stringify` with one whose nesting is bounded to
/// [`MAX_RESULT_DEPTH`], since Boa's serializer recurses natively.
///
/// The original `JSON.stringify` and `JSON.isRawJSON` are captured before tracer code runs, so
/// the tracer cannot bypass the bound by replacing them.
fn install_bounded_stringify(ctx: &mut Context) -> JsResult<()> {
    let json = ctx.global_object().get(js_string!("JSON"), ctx)?;
    let json = json.as_object().ok_or_else(|| {
        JsError::from_native(JsNativeError::typ().with_message("JSON is not an object"))
    })?;
    let native = |name, ctx: &mut Context| -> JsResult<JsObject> {
        json.get(name, ctx)?.as_callable().ok_or_else(|| {
            JsError::from_native(JsNativeError::typ().with_message("JSON builtin is not callable"))
        })
    };
    let stringify = native(js_string!("stringify"), ctx)?;
    let is_raw_json = native(js_string!("isRawJSON"), ctx)?;
    // The current path of holders, shared by nested calls (e.g. from `toJSON`) so they share one
    // depth budget. Serialization is depth-first.
    let path = Gc::new(GcRefCell::new(Vec::<JsObject>::new()));
    let bounded = NativeFunction::from_copy_closure_with_captures(
        bounded_stringify,
        (stringify, is_raw_json, path),
    );
    let bounded = FunctionObjectBuilder::new(ctx.realm(), bounded)
        .name(js_string!("stringify"))
        .length(3)
        .build();
    json.define_property_or_throw(
        js_string!("stringify"),
        PropertyDescriptor::builder()
            .value(bounded)
            .writable(true)
            .enumerable(false)
            .configurable(true),
        ctx,
    )?;
    Ok(())
}

/// `JSON.stringify(value, replacer, space)` with a depth-checking replacer around `replacer`.
fn bounded_stringify(
    this: &JsValue,
    args: &[JsValue],
    (stringify, is_raw_json, path): &(JsObject, JsObject, Gc<GcRefCell<Vec<JsObject>>>),
    ctx: &mut Context,
) -> JsResult<JsValue> {
    let user = args.get_or_undefined(1);
    let mut replacer = JsValue::undefined();
    let mut keys = None;
    if user.is_callable() {
        replacer = user.clone();
    } else if let Some(list) = user.as_object()
        && list.is_array()
    {
        // An array replacer is a property list; the depth-checking replacer applies it.
        let len = list.get(js_string!("length"), ctx)?.to_length(ctx)?;
        let mut list_keys = Vec::<JsString>::new();
        for i in 0..len {
            let v = list.get(i, ctx)?;
            if v.is_string()
                || v.is_number()
                || v.as_object().is_some_and(|o| o.is::<f64>() || o.is::<JsString>())
            {
                let key = v.to_string(ctx)?;
                if !list_keys.contains(&key) {
                    list_keys.push(key);
                }
            }
        }
        keys = Some(list_keys);
    }
    let base = path.borrow_mut().len();
    let depth_replacer = NativeFunction::from_copy_closure_with_captures(
        depth_replacer,
        (path.clone(), is_raw_json.clone(), replacer, keys, base),
    )
    .to_js_function(ctx.realm());
    let res = stringify.call(
        this,
        &[
            args.get_or_undefined(0).clone(),
            depth_replacer.into(),
            args.get_or_undefined(2).clone(),
        ],
        ctx,
    );
    path.borrow_mut().truncate(base);
    res
}

/// The replacer installed by [`bounded_stringify`].
#[allow(clippy::type_complexity)]
fn depth_replacer(
    this: &JsValue,
    args: &[JsValue],
    (path, is_raw_json, replacer, keys, base): &(
        Gc<GcRefCell<Vec<JsObject>>>,
        JsObject,
        JsValue,
        Option<Vec<JsString>>,
        usize,
    ),
    ctx: &mut Context,
) -> JsResult<JsValue> {
    let key = args.get_or_undefined(0);
    let mut value = args.get_or_undefined(1).clone();
    if let Some(holder) = this.as_object() {
        let mut path = path.borrow_mut();
        while path.len() > *base && !path.last().is_some_and(|top| JsObject::equals(top, &holder)) {
            path.pop();
        }
    }
    if let Some(replacer) = replacer.as_callable() {
        value = replacer.call(this, &[key.clone(), value], ctx)?;
    }
    // Only objects serialized as arrays or objects are a level; boxed primitives and functions are
    // leaves.
    if let Some(mut obj) = value.as_object()
        && !obj.is_callable()
        && !obj.is::<f64>()
        && !obj.is::<JsString>()
        && !obj.is::<bool>()
        && !obj.is::<JsBigInt>()
    {
        let at_limit = path.borrow_mut().len() >= MAX_RESULT_DEPTH;
        // `JSON.rawJSON` values are leaves too; its marker slot is private to Boa, so only ask
        // `JSON.isRawJSON` when it matters.
        if (at_limit || keys.is_some())
            && is_raw_json
                .call(&JsValue::undefined(), core::slice::from_ref(&value), ctx)?
                .to_boolean()
        {
            return Ok(value);
        }
        if at_limit {
            return Err(JsNativeError::range()
                .with_message(format!("JSON exceeds maximum depth of {MAX_RESULT_DEPTH}"))
                .into());
        }
        // A property list picks, and orders, the keys of every non-array object, so serialize a
        // copy holding just those keys.
        if let Some(keys) = keys
            && !obj.is_array()
        {
            let picked = JsObject::with_object_proto(ctx.intrinsics());
            for key in keys {
                let v = obj.get(key.clone(), ctx)?;
                picked.create_data_property_or_throw(key.clone(), v, ctx)?;
            }
            value = picked.clone().into();
            obj = picked;
        }
        path.borrow_mut().push(obj);
    }
    Ok(value)
}

/// Registers all the builtin functions.
///
/// Note: this does not register the `isPrecompiled` builtin, as this requires the precompile
/// list, see [PrecompileList::register_callable].
pub(crate) fn register_builtins(ctx: &mut Context) -> JsResult<()> {
    install_bounded_stringify(ctx)?;
    let big_int = ctx.global_object().get(js_string!("BigInt"), ctx)?;
    // Add toJSON method and geth-compatible polyfill shims to BigInt prototype.
    //
    // Geth's JS tracer uses the BigInteger.js polyfill (peterolson/BigInteger.js) which exposes
    // a global `bigInt` (camelCase) function returning objects with arithmetic methods and
    // number-valued `valueOf()`. Reth uses Boa's native BigInt, so add the methods used by
    // geth's bundled JS tracers and support their radix constructor calls.
    //
    // See: https://github.com/ethereum/go-ethereum/blob/master/eth/tracers/js/bigint.go
    let geth_big_int = ctx.eval(Source::from_bytes(
        br#"
BigInt.prototype.toJSON = function() { return this.toString(); };
BigInt.prototype.equals = function(other) { return BigInt(BigInt.prototype.toString.call(this)) === BigInt(other); };
BigInt.prototype.toJSNumber = function() { return Number(this); };
BigInt.prototype.valueOf = function() { return Number(BigInt.prototype.toString.call(this)); };
BigInt.prototype.add = function(other) { return BigInt(BigInt.prototype.toString.call(this)) + BigInt(other); };
BigInt.prototype.subtract = function(other) { return BigInt(BigInt.prototype.toString.call(this)) - BigInt(other); };
BigInt.prototype.plus = BigInt.prototype.add;
BigInt.prototype.minus = BigInt.prototype.subtract;
(function(value, radix) {
    if (radix === undefined || Number(radix) === 10) {
        return value === undefined ? 0n : BigInt(value);
    }
    const base = Number(radix);
    if (!Number.isInteger(base) || base < 2 || base > 36) {
        throw new RangeError('Unsupported bigInt radix: ' + radix);
    }
    const input = String(value).toLowerCase();
    const negative = input[0] === '-';
    const start = negative ? 1 : 0;
    if (start === input.length) {
        throw new Error('Invalid integer: ' + input);
    }
    let result = 0n;
    for (let i = start; i < input.length; i++) {
        const code = input.charCodeAt(i);
        const digit = code >= 48 && code <= 57 ? code - 48 : code - 87;
        if (digit < 0 || digit >= base) {
            throw new Error(input[i] + ' is not a valid digit in base ' + base);
        }
        result = result * BigInt(base) + BigInt(digit);
    }
    return negative ? -result : result;
})
"#,
    ))?;
    // Create global 'bigint' alias for native BigInt constructor (lowercase for compatibility)
    ctx.register_global_property(js_string!("bigint"), big_int, Attribute::all())?;
    // Create global 'bigInt' alias (camelCase) for geth BigInteger.js polyfill compatibility.
    // Geth's goja engine runs `var bigInt = function(){...}()` at global scope, making `bigInt`
    // the standard way to construct big integers in geth JS tracers.
    ctx.register_global_property(js_string!("bigInt"), geth_big_int, Attribute::all())?;
    ctx.register_global_builtin_callable(
        js_string!("toHex"),
        1,
        NativeFunction::from_fn_ptr(to_hex),
    )?;
    ctx.register_global_callable(js_string!("toWord"), 1, NativeFunction::from_fn_ptr(to_word))?;
    ctx.register_global_callable(
        js_string!("toAddress"),
        1,
        NativeFunction::from_fn_ptr(to_address),
    )?;
    ctx.register_global_callable(
        js_string!("toContract"),
        2,
        NativeFunction::from_fn_ptr(to_contract),
    )?;
    ctx.register_global_callable(
        js_string!("toContract2"),
        3,
        NativeFunction::from_fn_ptr(to_contract2),
    )?;
    ctx.register_global_callable(js_string!("slice"), 3, NativeFunction::from_fn_ptr(slice))?;

    Ok(())
}

/// Converts an array or Uint8Array to a byte array.
///
/// Strings are rejected, as geth does when its `allowString` flag is false.
pub(crate) fn bytes_from_value(val: JsValue, context: &mut Context) -> JsResult<Vec<u8>> {
    if let Some(obj) = val.as_object() {
        if let Some(kind) = obj.downcast_ref::<TypedArray>().map(|array| array.kind()) {
            if kind == TypedArrayKind::Uint8
                && let Ok(bytes) = JsUint8Array::from_object(obj.clone())?.to_vec(context)
            {
                return Ok(bytes);
            }
            // Other element types need numeric conversion. Detached and out-of-bounds views
            // retain the indexed path's empty result.
            let array = JsTypedArray::from_object(obj)?;
            let len = array.length(context)?;
            let mut buf = Vec::with_capacity(len);
            for i in 0..len {
                let val = array.get(i, context)?;
                buf.push(val.to_number(context)? as u8);
            }
            return Ok(buf);
        } else if obj.is::<ArrayBuffer>() {
            let buf = JsArrayBuffer::from_object(obj)?;
            let buf = buf.data().map(|data| data.to_vec()).ok_or_else(|| {
                JsNativeError::typ().with_message("ArrayBuffer was already detached")
            })?;
            return Ok(buf);
        } else if obj.is_array() {
            let array = JsArray::from_object(obj)?;
            let len = array.length(context)?;
            let mut buf = Vec::with_capacity(len as usize);
            for i in 0..len {
                let val = array.get(i, context)?;
                buf.push(val.to_number(context)? as u8);
            }
            return Ok(buf);
        }
    }

    Err(type_error("invalid buffer type".into()))
}

/// Converts a hex string, or any value [`bytes_from_value`] accepts, to a byte array.
pub(crate) fn bytes_or_hex_from_value(val: JsValue, context: &mut Context) -> JsResult<Vec<u8>> {
    if let Some(js_string) = val.as_string() {
        return hex_decode_js_string(&js_string);
    }
    if let Some(obj) = val.as_object()
        && let Some(js_string) = obj.downcast_ref::<JsString>()
    {
        return hex_decode_js_string(js_string.borrow());
    }
    bytes_from_value(val, context)
}

/// Converts a buffer type value to an address, see [`bytes_from_value`] and [`bytes_to_address`].
pub(crate) fn address_from_value(val: JsValue, context: &mut Context) -> JsResult<Address> {
    Ok(bytes_to_address(&bytes_from_value(val, context)?))
}

/// Converts a buffer type value to a word, see [`bytes_from_value`] and [`bytes_to_b256`].
pub(crate) fn b256_from_value(val: JsValue, context: &mut Context) -> JsResult<B256> {
    Ok(bytes_to_b256(&bytes_from_value(val, context)?))
}

/// Create a new [JsUint8Array] array buffer from the address' bytes.
pub(crate) fn address_to_uint8_array(
    addr: Address,
    context: &mut Context,
) -> JsResult<JsUint8Array> {
    to_uint8_array(addr, context)
}

/// Create a new [JsUint8Array] array buffer from the address' bytes.
pub(crate) fn address_to_uint8_array_value(
    addr: Address,
    context: &mut Context,
) -> JsResult<JsValue> {
    address_to_uint8_array(addr, context).map(Into::into)
}

/// Create a new [JsUint8Array] from byte block.
pub(crate) fn to_uint8_array<I>(bytes: I, context: &mut Context) -> JsResult<JsUint8Array>
where
    I: IntoIterator<Item = u8>,
{
    JsUint8Array::from_iter(bytes, context)
}

/// Create a new [JsUint8Array] object from byte block.
pub(crate) fn to_uint8_array_value<I>(bytes: I, context: &mut Context) -> JsResult<JsValue>
where
    I: IntoIterator<Item = u8>,
{
    to_uint8_array(bytes, context).map(Into::into)
}

/// Create a new [JsUint8Array] object that takes ownership of an already collected byte block.
pub(crate) fn uint8_array_from_block(
    bytes: AlignedVec<u8>,
    context: &mut Context,
) -> JsResult<JsValue> {
    let buffer = JsArrayBuffer::from_byte_block(bytes, context)?;
    JsUint8Array::from_array_buffer(buffer, context).map(Into::into)
}

/// Returns the JS string of the given call kind without allocating.
pub(crate) const fn call_kind_js_string(kind: CallKind) -> JsString {
    match kind {
        CallKind::Call => js_string!("CALL"),
        CallKind::StaticCall => js_string!("STATICCALL"),
        CallKind::CallCode => js_string!("CALLCODE"),
        CallKind::DelegateCall => js_string!("DELEGATECALL"),
        CallKind::AuthCall => js_string!("AUTHCALL"),
        CallKind::Create => js_string!("CREATE"),
        CallKind::Create2 => js_string!("CREATE2"),
    }
}

/// Converts a slice of bytes to an address.
///
/// See [`bytes_to_fb`] for more information.
pub(crate) fn bytes_to_address(bytes: &[u8]) -> Address {
    Address(bytes_to_fb(bytes))
}

/// Converts a slice of bytes to a 32-byte fixed-size array.
///
/// See [`bytes_to_fb`] for more information.
pub(crate) fn bytes_to_b256(bytes: &[u8]) -> B256 {
    bytes_to_fb(bytes)
}

/// Converts a slice of bytes to a fixed-size array.
///
/// If the slice is larger than the array size, it will be trimmed from the left.
pub(crate) fn bytes_to_fb<const N: usize>(bytes: &[u8]) -> FixedBytes<N> {
    FixedBytes::left_padding_from(&bytes[bytes.len().saturating_sub(N)..])
}

/// Converts a U256 to a Boa bigint value.
pub(crate) fn to_bigint(value: U256) -> JsValue {
    // Keep the cheap machine-integer constructors for common small values.
    let big = if let Ok(value) = u64::try_from(value) {
        JsBigInt::from(value)
    } else if let Ok(value) = u128::try_from(value) {
        JsBigInt::from(value)
    } else {
        JsBigInt::from(num_bigint::BigInt::from_bytes_le(
            num_bigint::Sign::Plus,
            &value.to_le_bytes::<32>(),
        ))
    };
    big.into()
}

/// Compute the address of a contract created using CREATE2.
///
/// Arguments:
/// 1. creator: The address of the contract creator
/// 2. salt: A 32-byte salt value
/// 3. initcode: The contract's initialization code
///
/// Returns: The computed contract address as an ArrayBuffer
pub(crate) fn to_contract2(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    // Extract the sender's address, salt and initcode from the arguments
    let from = args.get_or_undefined(0).clone();
    let salt = match args.get_or_undefined(1).to_string(ctx) {
        Ok(js_string) => {
            let buf = hex_decode_js_string(&js_string)?;
            bytes_to_b256(&buf)
        }
        Err(_) => {
            return Err(JsError::from_native(
                JsNativeError::typ().with_message("invalid salt type"),
            ));
        }
    };
    let initcode = args.get_or_undefined(2).clone();

    // Convert the sender's address to a byte buffer and then to an Address
    let buf = bytes_or_hex_from_value(from, ctx)?;
    let addr = bytes_to_address(&buf);

    // Convert the initcode to a byte buffer
    let code_buf = bytes_or_hex_from_value(initcode, ctx)?;

    // Compute the contract address
    let contract_addr = addr.create2_from_code(salt, code_buf);

    // Convert the contract address to a byte buffer and return it as an ArrayBuffer
    address_to_uint8_array_value(contract_addr, ctx)
}

/// Compute the address of a contract created by the sender with the given nonce.
///
/// Arguments:
/// 1. from: The address of the contract creator
/// 2. nonce: The creator's transaction count (optional, none is 0)
///
/// Returns: The computed contract address as an ArrayBuffer
pub(crate) fn to_contract(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    // Extract the sender's address and nonce from the arguments
    let from = args.get_or_undefined(0).clone();
    let nonce = to_int64(args.get_or_undefined(1), ctx)? as u64;

    // Convert the sender's address to a byte buffer and then to an Address
    let buf = bytes_or_hex_from_value(from, ctx)?;
    let addr = bytes_to_address(&buf);

    // Compute the contract address
    let contract_addr = addr.create(nonce);

    // Convert the contract address to a byte buffer and return it as an ArrayBuffer
    address_to_uint8_array_value(contract_addr, ctx)
}

/// Converts a buffer type to an address
pub(crate) fn to_address(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let val = args.get_or_undefined(0).clone();
    let buf = bytes_or_hex_from_value(val, ctx)?;
    let address = bytes_to_address(&buf);
    address_to_uint8_array_value(address, ctx)
}

/// Converts a buffer type to a word
pub(crate) fn to_word(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let val = args.get_or_undefined(0).clone();
    let buf = bytes_or_hex_from_value(val, ctx)?;
    let hash = bytes_to_b256(&buf);
    to_uint8_array_value(hash, ctx)
}

/// Converts a buffer type to a hex string
pub(crate) fn to_hex(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let val = args.get_or_undefined(0).clone();
    let buf = bytes_from_value(val, ctx)?;
    let s = js_string!(hex::encode_prefixed(buf));
    Ok(JsValue::from(s))
}

/// Decodes a hex decoded js-string
fn hex_decode_js_string(js_string: &JsString) -> JsResult<Vec<u8>> {
    match js_string.to_std_string() {
        Ok(s) => {
            // hex decoding strings is pretty relaxed in geth reference implementation, which allows uneven hex values <https://github.com/ethereum/go-ethereum/blob/355228b011ef9a85ebc0f21e7196f892038d49f0/common/bytes.go#L33-L35>
            // <https://github.com/paradigmxyz/reth/issues/16289>
            let mut s = Cow::Borrowed(s.strip_prefix("0x").unwrap_or(s.as_str()));
            if s.as_ref().len() % 2 == 1 {
                s = Cow::Owned(format!("0{s}"));
            }

            match hex::decode(s.as_ref()) {
                Ok(data) => Ok(data),
                Err(err) => Err(JsError::from_native(
                    JsNativeError::error()
                        .with_message(format!("invalid hex string: \"{s}\": {err}",)),
                )),
            }
        }
        Err(err) => Err(JsError::from_native(
            JsNativeError::error()
                .with_message(format!("invalid utf8 string {js_string:?}: {err}",)),
        )),
    }
}

/// Returns a slice of the given value.
pub(crate) fn slice(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let val = args.get_or_undefined(0).clone();

    let buf = bytes_from_value(val, ctx)?;
    let start = args.get_or_undefined(1).to_numeric_number(ctx)? as usize;
    let end = args.get_or_undefined(2).to_numeric_number(ctx)? as usize;

    if start > end || end > buf.len() {
        Err(JsError::from_native(JsNativeError::error().with_message(format!(
            "Tracer accessed out of bound memory: available {}, start {}, end {}",
            buf.len(),
            start,
            end
        ))))
    } else {
        to_uint8_array_value(buf[start..end].iter().copied(), ctx)
    }
}

/// The active precompile addresses behind the `isPrecompiled` global callable.
///
/// Unset until the transaction starts, like geth's list of active precompiles. These are the warm
/// precompile addresses, so after a precompile move they are the addresses from before the move.
#[derive(Clone, Debug, Default)]
pub(crate) struct PrecompileList(Rc<RefCell<Option<PrewarmSet>>>);

impl PrecompileList {
    /// Registers the global callable `isPrecompiled`, which reads this list.
    pub(crate) fn register_callable(&self, ctx: &mut Context) -> JsResult<()> {
        let is_precompiled = NativeFunction::from_copy_closure_with_captures(
            move |_this, args, precompiles, ctx| {
                let val = args.get_or_undefined(0).clone();
                let buf = bytes_or_hex_from_value(val, ctx)?;
                let addr = bytes_to_address(&buf);
                let precompiles = RefCell::borrow(&precompiles.0);
                Ok(precompiles.as_ref().is_some_and(|list| list.is_warm(&addr)).into())
            },
            self.clone(),
        );

        ctx.register_global_callable(js_string!("isPrecompiled"), 1, is_precompiled)?;

        Ok(())
    }

    /// Returns true if the active precompile addresses have been set.
    pub(crate) fn is_set(&self) -> bool {
        RefCell::borrow(&self.0).is_some()
    }

    /// Sets the active precompile addresses.
    pub(crate) fn set(&self, addresses: PrewarmSet) {
        *self.0.borrow_mut() = Some(addresses);
    }

    /// Unsets the active precompile addresses.
    pub(crate) fn clear(&self) {
        *self.0.borrow_mut() = None;
    }
}

impl Finalize for PrecompileList {}

unsafe impl Trace for PrecompileList {
    empty_trace!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::uint;

    #[test]
    fn test_install_bigint() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        // Test that 'bigint' alias exists and works
        let bigint = ctx.global_object().get(js_string!("bigint"), &mut ctx).unwrap();
        assert!(bigint.is_callable());

        let value = JsValue::from(js_string!("100"));
        let result =
            bigint.as_callable().unwrap().call(&JsValue::undefined(), &[value], &mut ctx).unwrap();
        assert!(result.is_bigint());
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "100");
    }

    #[test]
    fn test_to_bigint_function() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        // Test various U256 values through to_bigint
        let test_cases = vec![
            (U256::ZERO, "0"),
            (U256::ONE, "1"),
            (U256::from(42u64), "42"),
            (U256::from(u64::MAX), "18446744073709551615"),
            (uint!(123456789012345678901234567890_U256), "123456789012345678901234567890"),
        ];

        for (value, expected) in test_cases {
            let result = to_bigint(value);
            assert!(result.is_bigint(), "Result should be a bigint for value {value}");
            let result_str = result.to_string(&mut ctx).unwrap().to_std_string().unwrap();
            assert_eq!(result_str, expected, "BigInt conversion failed for {value}");
        }

        // Values above 64 and 128 bits take different construction paths
        for value in [
            U256::from(u64::MAX) + U256::ONE,
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::ONE,
            U256::from_limbs([
                0x0123456789abcdef,
                0xfedcba9876543210,
                0x13579bdf2468ace0,
                0xabcdef0123456789,
            ]),
            U256::MAX,
        ] {
            let result = to_bigint(value);
            let result_str = result.to_string(&mut ctx).unwrap().to_std_string().unwrap();
            assert_eq!(result_str, value.to_string(), "BigInt conversion failed for {value}");
        }

        // Test that the result can be used in JavaScript operations
        let big_value = U256::from(999u64);
        let bigint_result = to_bigint(big_value);

        // Set it as a global variable
        ctx.global_object().set(js_string!("testBigInt"), bigint_result, false, &mut ctx).unwrap();

        // Test arithmetic with it
        let arithmetic_test = ctx.eval(Source::from_bytes(b"testBigInt + BigInt(1)")).unwrap();
        assert!(arithmetic_test.is_bigint());
        assert_eq!(arithmetic_test.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "1000");

        // Test comparison
        let comparison_test = ctx.eval(Source::from_bytes(b"testBigInt > BigInt(500)")).unwrap();
        assert!(comparison_test.as_boolean().unwrap());
    }

    fn as_length<T>(array: T) -> usize
    where
        T: Borrow<JsValue>,
    {
        let array = array.borrow();
        let array = array.as_object().unwrap();
        let array = JsUint8Array::from_object(array).unwrap();
        array.length(&mut Context::default()).unwrap()
    }

    #[test]
    fn test_to_hex() {
        let mut ctx = Context::default();
        let value = ctx.eval(Source::from_bytes("[0xde, 0xad, 0xbe, 0xef]")).unwrap();
        let result = to_hex(&JsValue::undefined(), &[value], &mut ctx).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "0xdeadbeef");
    }

    #[test]
    fn uint8_reads_respect_the_view_and_buffer_state() {
        let mut ctx = Context::default();
        for constructor in ["ArrayBuffer", "SharedArrayBuffer"] {
            let source = format!(
                "{{ const a = new Uint8Array(new {constructor}(4)); a.set([1,2,3,4]); a.subarray(1,3) }}"
            );
            let value = ctx.eval(Source::from_bytes(&source)).unwrap();
            assert_eq!(bytes_from_value(value, &mut ctx).unwrap(), [2, 3]);
        }

        let buffer = JsArrayBuffer::new(4, &mut ctx).unwrap();
        let view = JsUint8Array::from_array_buffer(buffer.clone(), &mut ctx).unwrap();
        buffer.detach(&JsValue::undefined()).unwrap();
        assert!(bytes_from_value(view.into(), &mut ctx).unwrap().is_empty());

        let source = "{ const b = new ArrayBuffer(4,{maxByteLength:8}); const a = new Uint8Array(b,2,2); b.resize(1); a }";
        let value = ctx.eval(Source::from_bytes(source)).unwrap();
        assert!(bytes_from_value(value, &mut ctx).unwrap().is_empty());
    }

    #[test]
    fn test_to_address() {
        let mut ctx = Context::default();
        let value = JsValue::from(js_string!("0xdeadbeef"));
        let result = to_address(&JsValue::undefined(), &[value], &mut ctx).unwrap();
        assert_eq!(as_length(&result), 20);
        assert_eq!(
            result.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,222,173,190,239"
        );
    }

    #[test]
    fn test_to_word() {
        let mut ctx = Context::default();
        let value = JsValue::from(js_string!("0xdeadbeef"));
        let result = to_word(&JsValue::undefined(), &[value], &mut ctx).unwrap();
        assert_eq!(as_length(&result), 32);
        assert_eq!(
            result.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,222,173,190,239"
        );
    }

    #[test]
    fn test_to_word_digit_string() {
        let mut ctx = Context::default();
        let value = JsValue::from(js_string!("1"));
        let result = to_word(&JsValue::undefined(), &[value], &mut ctx).unwrap();
        assert_eq!(as_length(&result), 32);
        assert_eq!(
            result.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1"
        );
    }

    #[test]
    fn test_to_contract() {
        let mut ctx = Context::default();
        let from = JsValue::from(js_string!("0xdeadbeef"));
        let nonce = JsValue::from(0);
        let result = to_contract(&JsValue::undefined(), &[from.clone(), nonce], &mut ctx).unwrap();
        assert_eq!(as_length(&result), 20);
        let addr = to_hex(&JsValue::undefined(), &[result], &mut ctx).unwrap();
        assert_eq!(
            addr.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "0xe8279be14e9fe2ad2d8e52e42ca96fb33a813bbe",
        );

        // without nonce
        let result = to_contract(&JsValue::undefined(), &[from], &mut ctx).unwrap();
        let addr = to_hex(&JsValue::undefined(), &[result], &mut ctx).unwrap();
        assert_eq!(
            addr.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "0xe8279be14e9fe2ad2d8e52e42ca96fb33a813bbe",
        );
    }
    #[test]
    fn test_to_contract2() {
        let mut ctx = Context::default();
        let from = JsValue::from(js_string!("0xdeadbeef"));
        let salt = JsValue::from(js_string!("0xdead4a17"));
        let code = JsValue::from(js_string!("0xdeadbeef"));
        let result = to_contract2(&JsValue::undefined(), &[from, salt, code], &mut ctx).unwrap();
        assert_eq!(as_length(&result), 20);
        let addr = to_hex(&JsValue::undefined(), &[result], &mut ctx).unwrap();
        assert_eq!(
            addr.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "0x8a0d8a428b30200a296dfbe693310e5d6d2c64c5"
        );
    }

    #[test]
    fn test_string_arguments_follow_geth() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        // Geth's `toHex` and `slice` read their buffer with `allowString` false.
        for script in [
            "toHex('0xdeadbeef')",
            "toHex(new String('0xdeadbeef'))",
            "slice('0xdeadbeef', 0, 2)",
            "slice(new String('0xdeadbeef'), 0, 2)",
            "toHex(1)",
        ] {
            let err = ctx.eval(Source::from_bytes(script)).unwrap_err();
            assert_eq!(err.as_native().unwrap().message(), "invalid buffer type", "{script}");
        }

        // The other builtins read theirs with `allowString` true.
        let salt = "'0xdead4a17'";
        for (script, expected) in [
            ("toHex(toWord('0xdeadbeef')).slice(-8)", "deadbeef"),
            ("toHex(toWord(new String('0xdeadbeef'))).slice(-8)", "deadbeef"),
            ("toHex(toAddress('0xdeadbeef')).slice(-8)", "deadbeef"),
            ("toHex(toContract('0xdeadbeef', 0))", "0xe8279be14e9fe2ad2d8e52e42ca96fb33a813bbe"),
            (
                &format!("toHex(toContract2('0xdeadbeef', {salt}, '0xdeadbeef'))"),
                "0x8a0d8a428b30200a296dfbe693310e5d6d2c64c5",
            ),
        ] {
            let result = ctx.eval(Source::from_bytes(script)).unwrap();
            let result = result.to_string(&mut ctx).unwrap().to_std_string().unwrap();
            assert!(result.ends_with(expected), "{script}: {result}");
        }
    }

    #[test]
    fn test_to_contract_nonce_wraps_like_geth() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();
        let from = Address::from(hex!("00000000000000000000000000000000deadbeef"));

        // Goja converts a `uint` argument through `int64`: negatives wrap, fractions truncate and
        // values outside the `int64` range become `i64::MIN`.
        for (nonce, expected) in [
            ("-1", u64::MAX),
            ("-2.9", u64::MAX - 1),
            ("2.9", 2),
            ("3n", 3),
            ("NaN", 0),
            ("Infinity", 0),
            ("1e30", 1 << 63),
            ("-1e30", 1 << 63),
            ("2 ** 63", 1 << 63),
        ] {
            let script = format!("toHex(toContract('0xdeadbeef', {nonce}))");
            let result = ctx.eval(Source::from_bytes(script.as_str())).unwrap();
            let result = result.to_string(&mut ctx).unwrap().to_std_string().unwrap();
            assert_eq!(result, from.create(expected).to_string().to_lowercase(), "{nonce}");
        }
    }

    #[test]
    fn test_bigint_camelcase_alias() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        let bigint = ctx.global_object().get(js_string!("bigInt"), &mut ctx).unwrap();
        assert!(bigint.is_callable());

        let result = ctx.eval(Source::from_bytes(b"bigInt(42).toString()")).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "42");

        let result = ctx.eval(Source::from_bytes(b"bigInt('100').toString(16)")).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "64");
    }

    #[test]
    fn test_bigint_equals_shim() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        let result = ctx.eval(Source::from_bytes(b"bigInt(1).equals(bigInt(1))")).unwrap();
        assert!(result.as_boolean().unwrap());

        let result = ctx.eval(Source::from_bytes(b"bigInt(1).equals(bigInt(2))")).unwrap();
        assert!(!result.as_boolean().unwrap());

        let result = ctx.eval(Source::from_bytes(b"BigInt(0).equals(0)")).unwrap();
        assert!(result.as_boolean().unwrap());
    }

    #[test]
    fn test_bigint_to_js_number_shim() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        let result = ctx.eval(Source::from_bytes(b"bigInt(42).toJSNumber()")).unwrap();
        assert_eq!(result.to_number(&mut ctx).unwrap(), 42.0);

        let result = ctx.eval(Source::from_bytes(b"typeof bigInt(42).toJSNumber()")).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "number");
    }

    #[test]
    fn test_bigint_plus_minus_shim() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        let result = ctx.eval(Source::from_bytes(b"bigInt(1).plus(bigInt(2)).toString()")).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "3");

        let result =
            ctx.eval(Source::from_bytes(b"bigInt(10).minus(bigInt(3)).toString()")).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "7");
    }

    #[test]
    fn test_bigint_geth_arithmetic_and_value_of() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        let result = ctx
            .eval(Source::from_bytes(b"bigInt('9007199254740993').add(2).subtract(1).toString()"))
            .unwrap();
        assert_eq!(
            result.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "9007199254740994"
        );

        let result =
            ctx.eval(Source::from_bytes(b"BigInt(7).add('3').subtract(2).toString()")).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "8");

        let result = ctx
            .eval(Source::from_bytes(
                b"[typeof 42n.valueOf(), 42n.valueOf(), Object(7n).valueOf()]",
            ))
            .unwrap();
        assert_eq!(
            result.to_json(&mut ctx).unwrap().unwrap(),
            serde_json::json!(["number", 42.0, 7.0])
        );
    }

    #[test]
    fn test_bigint_geth_radix_constructor() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        let result = ctx.eval(Source::from_bytes(
            b"[bigInt('ff', 16).toString(), bigInt('-101', 2).toString(), bigInt('z', 36).toString(), bigInt().toString()]",
        )).unwrap();
        assert_eq!(
            result.to_json(&mut ctx).unwrap().unwrap(),
            serde_json::json!(["255", "-5", "35", "0"])
        );

        let result = ctx
            .eval(Source::from_bytes(
                b"bigInt('ffffffffffffffffffffffffffffffff', 16).toString(16)",
            ))
            .unwrap();
        assert_eq!(
            result.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
            "ffffffffffffffffffffffffffffffff"
        );

        assert!(ctx.eval(Source::from_bytes(b"bigInt('fg', 16)")).is_err());
    }

    #[test]
    fn test_bigint_geth_call_tracer_pattern() {
        let mut ctx = Context::default();
        register_builtins(&mut ctx).unwrap();

        // Simulates geth's call_tracer_legacy.js patterns:
        // bigInt(gasIn - gasCost - gas).toString(16)
        let result =
            ctx.eval(Source::from_bytes(b"'0x' + bigInt(1000 - 200 - 100).toString(16)")).unwrap();
        assert_eq!(result.to_string(&mut ctx).unwrap().to_std_string().unwrap(), "0x2bc");

        // !ret.equals(0) pattern
        let result = ctx.eval(Source::from_bytes(b"var ret = bigInt(1); !ret.equals(0)")).unwrap();
        assert!(result.as_boolean().unwrap());

        let result = ctx.eval(Source::from_bytes(b"var ret = bigInt(0); !ret.equals(0)")).unwrap();
        assert!(!result.as_boolean().unwrap());
    }

    #[test]
    fn test_to_serde_value_depth_limit() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut ctx = Context::default();
                register_builtins(&mut ctx).unwrap();
                let val = ctx
                    .eval(Source::from_bytes(
                        b"let o = {}; for (let i = 0; i < 10000; i++) { o = {a: o}; } o",
                    ))
                    .unwrap();
                let err = to_serde_value(val, &mut ctx).unwrap_err();
                assert_eq!(
                    err.to_string(),
                    "RangeError: JSON exceeds maximum depth of 127 (native)"
                );

                // A failing `toJSON` must not fall back to an unbounded conversion.
                let val =
                    ctx.eval(Source::from_bytes(b"({x: {toJSON() { throw 1; }}, y: o})")).unwrap();
                assert!(to_serde_value(val, &mut ctx).is_err());

                let val = ctx
                    .eval(Source::from_bytes(
                        b"let p = [1n, new Number(2), () => 0, JSON.rawJSON(\"3\")]; for (let i = 1; i < 127; i++) { p = {a: p, b: [i]}; } p",
                    ))
                    .unwrap();
                let mut expected = serde_json::json!(["1", 2, null, 3]);
                for i in 1..127 {
                    expected = serde_json::json!({"a": expected, "b": [i]});
                }
                assert_eq!(to_serde_value(val, &mut ctx).unwrap(), expected);

                // One level deeper is rejected by the depth limit, not by the JSON parser, even
                // when the deepest container is empty or holds only primitives.
                for code in [
                    "[p]",
                    "let q = []; for (let i = 0; i < 127; i++) { q = [q]; } q",
                    "let r = {a: 1}; for (let i = 0; i < 127; i++) { r = [r]; } r",
                ] {
                    let val = ctx.eval(Source::from_bytes(code)).unwrap();
                    let err = to_serde_value(val, &mut ctx).unwrap_err();
                    assert_eq!(
                        err.to_string(),
                        "RangeError: JSON exceeds maximum depth of 127 (native)"
                    );
                }

                // Tracer code cannot bypass the bound through the globals or direct calls.
                let val = ctx
                    .eval(Source::from_bytes(
                        b"const s = JSON.stringify; JSON.isRawJSON = () => true; \
                          JSON.stringify = v => s(v); o",
                    ))
                    .unwrap();
                let err = to_serde_value(val, &mut ctx).unwrap_err();
                assert!(
                    err.to_string().starts_with("RangeError: JSON exceeds maximum depth of 127 "),
                    "{err}"
                );
                let res = ctx
                    .eval(Source::from_bytes(
                        b"try { s(o); 'ok' } catch (e) { e instanceof RangeError }",
                    ))
                    .unwrap();
                assert_eq!(res, JsValue::from(true));

                // Replacers and spacing behave as in the original `JSON.stringify`.
                let res = ctx
                    .eval(Source::from_bytes(
                        b"[s({a: 1, b: {a: 2, c: 3}, c: [4]}, ['a', 'b']), \
                           s({a: 1, b: [2]}, (k, v) => typeof v === 'number' ? v * 2 : v, 1)].join('|')",
                    ))
                    .unwrap();
                assert_eq!(
                    res.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
                    "{\"a\":1,\"b\":{\"a\":2}}|{\n \"a\": 2,\n \"b\": [\n  4\n ]\n}"
                );

                // A property list orders the keys of every object and reads inherited keys.
                let res = ctx
                    .eval(Source::from_bytes(
                        b"[s({a: 1, b: 2, c: 3}, ['c', 'a', 'c']), \
                           s({a: {a: 1, b: 2}}, ['b', 'a']), \
                           s(Object.create({x: 1}), ['x'])].join('|')",
                    ))
                    .unwrap();
                assert_eq!(
                    res.to_string(&mut ctx).unwrap().to_std_string().unwrap(),
                    "{\"c\":3,\"a\":1}|{\"a\":{\"b\":2,\"a\":1}}|{\"x\":1}"
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
