#![doc = include_str!("../README.md")]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

use proc_macro::TokenStream;
use proc_macro2::{Delimiter, Group, TokenStream as TokenStream2, TokenTree};
use quote::{quote, quote_spanned};
use syn::{
    AngleBracketedGenericArguments, FnArg, GenericArgument, GenericParam, Ident, ItemFn, LitStr,
    Pat, PatIdent, PatSlice, PathArguments, ReturnType, Stmt, Token, Type, TypeInfer,
    TypeParamBound, TypePath, TypeSlice,
    parse::{Parse, ParseStream},
    parse_macro_input,
    punctuated::Punctuated,
    spanned::Spanned,
};

/// Generates an `Instruction` impl for an instruction function definition.
///
/// ## Parameters
///
/// - `cx: _`: Optional instruction context. It exposes `pc`, `gas`, and `state`, which are needed
///   for immediates, memory, host access, dynamic gas, active version data, and message or
///   transaction state.
/// - `[a, b]: [Word]`: Automatic stack inputs. The macro checks stack bounds and binds one
///   reference per non-`_` pattern. Inputs that overlap output slots are shared reborrows of the
///   output slot; other inputs are shared references. Use reference patterns like `[&x]: [Word]` to
///   copy.
/// - `-> out`: Automatic stack output. The output name is a mutable `Word` slot. At most one output
///   is supported.
/// - `-> Result`: Fallible instruction with no automatic outputs. The body must evaluate to
///   `evm2::interpreter::Result`, so `?` can be used to return an `InstrStop`.
/// - `-> Result<out>`: Fallible instruction with automatic outputs. The body gets mutable output
///   slots and may use `?`; no explicit final `Ok(())` is needed.
///
/// ## Attributes
///
/// - `#[instruction(no_stack_preamble)]`: Disables automatic stack input and output handling. The
///   body receives a `stack` local and is responsible for all stack reads, writes, and bounds
///   checks.
/// - `#[instruction(moves_pc)]`: Marks an instruction that moves the program counter itself, as
///   `JUMP` and `JUMPI` do. The dispatch leaves the program counter alone only at the `JUMP` and
///   `JUMPI` opcodes. The logic of such an instruction is only correct at its own opcode, and a
///   hook that skipped it would run it again, so it gets no logic and no hooks.
/// - `#[instruction(dynamic_gas)]`: Exposes `cx.gas` and marks the instruction as needing access to
///   mutable gas state.
/// - `#[instruction(hooked)]`: Marks an instruction that may run inspector hooks or host code that
///   read the interpreter. Before the instruction runs, the dispatch stores the latest pc, stack
///   length and gas into the interpreter, so `hooked` implies `dynamic_gas`. After it returns, the
///   dispatch picks up a change of the inspector's config. Set it on an instruction that runs a
///   child message. The `call`, `call_end`, `create` and `create_end` hooks get the interpreter
///   from inside such an instruction. `step` and `step_end` get the current state from the
///   dispatch, and `initialize_interp` runs at frame start, so they need no flag. An instruction
///   that only reaches `log` or `selfdestruct` needs none either, because those hooks get the host,
///   which has no current frame. Flag it if a hook starts receiving the interpreter.
/// - `#[instruction(EvmTypes = CustomTypes)]`: Implements the instruction for a concrete EVM type
///   family instead of generating a generic implementation.
/// - `#[instruction(EvmTypes: CustomTypesTrait)]`: Adds a trait bound to the generated generic EVM
///   types parameter.
/// - `#[instruction(EvmTypes<Host<'static>: CustomHostTrait>)]`: Adds associated-type constraints
///   to the generated generic EVM types implementation.
///
/// ## Logic and hooks
///
/// The generated type also implements `evm2::interpreter::Hookable` and, with automatic stack
/// handling, `evm2::interpreter::InstructionLogic` and, unless `hooked`, carries its
/// `evm2::interpreter::SlotLogic`; see `evm2::interpreter::logic`. `hook!()` in a body is an
/// `evm2::interpreter::HookPoints` type for helpers such as `sstore_inner::<_, hook!()>`: `()`,
/// which runs nothing, in the stack handler, and `HookPointsOf<Self, H>`, which runs the hooks
/// `H`, in the hooked copy.
///
/// Outside the arguments of other macros, `out.write(x)` and `out.write_u64(x)` on an output are
/// the `evm2::utils::WordExt` writes whatever other traits are in scope, and the logic turns them
/// into plain assignments.
///
/// ## Examples
///
/// ### Full Signature
///
/// ```ignore
/// use evm2::interpreter::{Result, Word};
/// use evm2_macros::instruction;
///
/// #[instruction]
/// fn opcode_name(cx: _, [a, b, c]: [Word]) -> Result<out> {
///     cx.gas.spend(3)?;
///     *out = a.wrapping_add(*b).wrapping_add(*c);
/// }
/// ```
///
/// ### Stack only
///
/// Stack-only instructions can omit `cx: _` and `Result`:
///
/// ```ignore
/// use evm2::interpreter::Word;
/// use evm2_macros::instruction;
///
/// #[instruction]
/// fn add([a, b]: [Word]) -> out {
///     *out = a.wrapping_add(*b);
/// }
/// ```
///
/// ### No stack preamble
///
/// ```ignore
/// use evm2::interpreter::{Result, Word};
/// use evm2_macros::instruction;
///
/// #[instruction(no_stack_preamble)]
/// fn no_stack_preamble_opcode(cx: _) -> Result {
///     cx.gas.spend(2)?;
///     stack.push(Word::ZERO)
/// }
/// ```
#[proc_macro_attribute]
pub fn instruction(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args =
        parse_macro_input!(attr with Punctuated::<InstructionAttr, Token![,]>::parse_terminated);
    let attrs = match InstructionAttrs::parse(args) {
        Ok(attrs) => attrs,
        Err(err) => return err.to_compile_error().into(),
    };
    let input = parse_macro_input!(item as ItemFn);
    expand_instruction(attrs, input).into()
}

enum InstructionAttr {
    Flag(Ident),
    EvmTypesConcrete { span: proc_macro2::Span, evm_types: Type },
    EvmTypesBounds { span: proc_macro2::Span, bounds: Punctuated<TypeParamBound, Token![+]> },
    EvmTypesArgs { span: proc_macro2::Span, args: AngleBracketedGenericArguments },
}

impl Parse for InstructionAttr {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let ident = input.parse::<Ident>()?;
        if ident == "EvmTypes" {
            let span = ident.span();
            if input.peek(Token![=]) {
                input.parse::<Token![=]>()?;
                Ok(Self::EvmTypesConcrete { span, evm_types: input.parse()? })
            } else if input.peek(Token![:]) {
                input.parse::<Token![:]>()?;
                Ok(Self::EvmTypesBounds {
                    span,
                    bounds: Punctuated::<TypeParamBound, Token![+]>::parse_separated_nonempty(
                        input,
                    )?,
                })
            } else if input.peek(Token![<]) {
                Ok(Self::EvmTypesArgs { span, args: input.parse()? })
            } else {
                Err(syn::Error::new_spanned(
                    ident,
                    "expected `=`, `:`, or `<...>` after `EvmTypes`",
                ))
            }
        } else {
            Ok(Self::Flag(ident))
        }
    }
}

#[derive(Clone, Default)]
struct InstructionAttrs {
    no_stack_preamble: bool,
    moves_pc: bool,
    dynamic_gas: bool,
    hooked: bool,
    evm_types: Option<Type>,
    evm_types_span: Option<proc_macro2::Span>,
    evm_types_bounds: Vec<Punctuated<TypeParamBound, Token![+]>>,
    evm_types_args: Option<AngleBracketedGenericArguments>,
}

impl InstructionAttrs {
    fn parse(args: Punctuated<InstructionAttr, Token![,]>) -> syn::Result<Self> {
        let mut attrs = Self::default();
        for arg in args {
            match arg {
                InstructionAttr::Flag(arg) if arg == "no_stack_preamble" => {
                    attrs.no_stack_preamble = true;
                }
                InstructionAttr::Flag(arg) if arg == "moves_pc" => {
                    attrs.moves_pc = true;
                }
                InstructionAttr::Flag(arg) if arg == "dynamic_gas" => {
                    attrs.dynamic_gas = true;
                }
                InstructionAttr::Flag(arg) if arg == "hooked" => {
                    attrs.hooked = true;
                    attrs.dynamic_gas = true;
                }
                InstructionAttr::Flag(arg) => {
                    return Err(syn::Error::new_spanned(
                        arg,
                        "unsupported #[instruction] argument",
                    ));
                }
                InstructionAttr::EvmTypesConcrete { span, evm_types } => {
                    if attrs.evm_types.replace(evm_types).is_some() {
                        return Err(syn::Error::new(span, "duplicate `EvmTypes` argument"));
                    }
                    attrs.evm_types_span = Some(span);
                }
                InstructionAttr::EvmTypesBounds { span, bounds } => {
                    attrs.evm_types_span.get_or_insert(span);
                    attrs.evm_types_bounds.push(bounds);
                }
                InstructionAttr::EvmTypesArgs { span, args } => {
                    if attrs.evm_types_args.replace(args).is_some() {
                        return Err(syn::Error::new(span, "duplicate `EvmTypes<...>` argument"));
                    }
                    attrs.evm_types_span.get_or_insert(span);
                }
            }
        }
        if attrs.evm_types.is_some()
            && (!attrs.evm_types_bounds.is_empty() || attrs.evm_types_args.is_some())
        {
            return Err(syn::Error::new(
                attrs.evm_types_span.unwrap_or_else(proc_macro2::Span::call_site),
                "`EvmTypes = ...` cannot be combined with generic `EvmTypes` bounds",
            ));
        }
        Ok(attrs)
    }
}

fn expand_instruction(instruction_attrs: InstructionAttrs, input: ItemFn) -> TokenStream2 {
    let fn_attrs = input.attrs;
    let vis = input.vis;
    let sig = input.sig;
    let ident = sig.ident;
    let asm_comment = LitStr::new(&ident.to_string(), ident.span());
    let generics = sig.generics;
    let impl_params = generics.params.clone();
    let evm_types_span = instruction_attrs.evm_types_span.unwrap_or_else(|| ident.span());
    let evm_types_ident = Ident::new("__Evm2T", evm_types_span);
    let evm_types = instruction_attrs
        .evm_types
        .as_ref()
        .map(|ty| quote! { #ty })
        .unwrap_or_else(|| quote! { #evm_types_ident });
    let struct_generics = match (&instruction_attrs.evm_types, impl_params.is_empty()) {
        (Some(_), true) => quote! {},
        (Some(_), false) => quote! { <#impl_params> },
        (None, true) => quote! { <#evm_types_ident> },
        (None, false) => quote! { <#evm_types_ident, #impl_params> },
    };
    let type_params = generics.params.iter().map(generic_param_ident);
    let type_generics = if instruction_attrs.evm_types.is_some() {
        if generics.params.is_empty() {
            quote! {}
        } else {
            quote! { <#(#type_params),*> }
        }
    } else {
        quote! { <#evm_types_ident #(, #type_params)*> }
    };
    let evm_types_bound = if let Some(args) = instruction_attrs.evm_types_args {
        quote! { evm2::EvmTypesHost #args }
    } else {
        quote! { evm2::EvmTypesHost }
    };
    let evm_types_bounds = instruction_attrs.evm_types_bounds;
    let where_predicates =
        generics.where_clause.as_ref().map(|where_clause| &where_clause.predicates);
    let where_clause = if let Some(predicates) = where_predicates {
        quote! { where #evm_types: #evm_types_bound #( + #evm_types_bounds)*, #predicates }
    } else {
        quote! { where #evm_types: #evm_types_bound #( + #evm_types_bounds)* }
    };
    let outputs = match parse_return(sig.output) {
        Ok(outputs) => outputs,
        Err(err) => return err.to_compile_error(),
    };

    let mut has_cx = false;
    let mut cx_arg = None;
    let mut inputs = Vec::new();
    let mut has_stack_inputs = false;
    for arg in sig.inputs {
        let FnArg::Typed(arg) = arg else {
            return syn::Error::new_spanned(arg, "`self` is not supported in #[instruction]")
                .to_compile_error();
        };
        if is_infer(&arg.ty) {
            let Pat::Ident(PatIdent { ident, .. }) = *arg.pat else {
                return syn::Error::new_spanned(arg.pat, "expected an identifier for `cx: _`")
                    .to_compile_error();
            };
            if has_cx {
                return syn::Error::new_spanned(ident, "duplicate `cx: _` argument")
                    .to_compile_error();
            }
            has_cx = true;
            cx_arg = Some(ident);
        } else if is_word_slice(&arg.ty) {
            let Pat::Slice(PatSlice { elems, .. }) = *arg.pat else {
                return syn::Error::new_spanned(
                    arg.pat,
                    "expected a slice pattern like `[a, b]` for `[Word]` stack inputs",
                )
                .to_compile_error();
            };
            if let Some(rest) = elems.iter().find(|pat| matches!(pat, Pat::Rest(_))) {
                return syn::Error::new_spanned(rest, "`..` is not supported in stack inputs")
                    .to_compile_error();
            }
            if std::mem::replace(&mut has_stack_inputs, true) {
                return syn::Error::new_spanned(
                    elems,
                    "duplicate `[..]: [Word]` stack inputs argument",
                )
                .to_compile_error();
            }
            inputs.extend(elems);
        } else {
            return syn::Error::new_spanned(
                arg,
                "unsupported #[instruction] argument; use `cx: _` for context or `[a, b]: [Word]` for stack inputs",
            )
            .to_compile_error();
        }
    }

    if instruction_attrs.no_stack_preamble && (!inputs.is_empty() || !outputs.is_empty()) {
        return syn::Error::new(
            ident.span(),
            "stack inputs and outputs are not supported with `no_stack_preamble`",
        )
        .to_compile_error();
    }

    let body = body(input.block.stmts, outputs.is_empty());
    let hooks_ident = Ident::new("__Evm2H", ident.span());
    let hooked_points = quote! { evm2::interpreter::HookPointsOf<Self, #hooks_ident> };
    let mut has_hooks = false;
    let hooked_body = rewrite_body(body.clone(), &hooked_points, &outputs, false, &mut has_hooks);
    let body = rewrite_body(body, &quote! { () }, &outputs, true, &mut has_hooks);
    let (stack_setup, stack_bindings) = if instruction_attrs.no_stack_preamble {
        (None, None)
    } else {
        (Some(stack_setup(&inputs, &outputs)), Some(stack_bindings(&inputs, &outputs)))
    };
    let body = if outputs.len() > inputs.len() {
        // The setup committed the new length, but the output slot is only written by the body.
        // The bindings stay inside the closure so that an output named `stack` cannot shadow the
        // stack in the rollback.
        let (input_count, output_count) = (inputs.len(), outputs.len());
        quote! {
            let __evm2_result = (|| -> evm2::interpreter::Result { #stack_bindings #body })();
            evm2::interpreter::private::instr_stack_rollback(
                &mut stack,
                #input_count,
                #output_count,
                __evm2_result,
            )
        }
    } else {
        quote! { #stack_bindings #body }
    };
    let cx = cx_arg.unwrap_or_else(|| Ident::new("cx", ident.span()));
    let cx_setup = has_cx.then(|| {
        if instruction_attrs.dynamic_gas {
            quote! {
                let (__evm2_gas, __evm2_state) = unsafe {
                    evm2::interpreter::private::split_gas_state(__evm2_state)
                };
                let mut #cx = evm2::interpreter::GasInstructionCx::<#evm_types> {
                    pc: __evm2_pc,
                    gas: __evm2_gas,
                    state: __evm2_state,
                    _non_exhaustive: (),
                };
            }
        } else {
            quote! {
                let mut #cx = evm2::interpreter::private::InstructionCx::<#evm_types> {
                    pc: __evm2_pc,
                    state: __evm2_state,
                    _non_exhaustive: (),
                };
            }
        }
    });
    // The hooked copies of the body get their context from the hooks' `__evm2_cx`.
    let hooked_cx_setup = has_cx.then(|| {
        if instruction_attrs.dynamic_gas {
            quote! {
                let mut #cx = evm2::interpreter::GasInstructionCx::<#evm_types> {
                    pc: &mut *__evm2_cx.pc,
                    gas: &mut *__evm2_cx.gas,
                    state: &mut *__evm2_cx.state,
                    _non_exhaustive: (),
                };
            }
        } else {
            quote! {
                let mut #cx = evm2::interpreter::private::InstructionCx::<#evm_types> {
                    pc: &mut *__evm2_cx.pc,
                    state: &mut *__evm2_cx.state,
                    _non_exhaustive: (),
                };
            }
        }
    });
    let flags = {
        let mut flags = quote! { evm2::interpreter::private::InstructionFlags::empty() };
        if instruction_attrs.dynamic_gas {
            flags = quote! {
                #flags.union(evm2::interpreter::private::InstructionFlags::DYNAMIC_GAS)
            };
        }
        if instruction_attrs.hooked {
            flags = quote! {
                #flags.union(evm2::interpreter::private::InstructionFlags::HOOKED)
            };
        }
        flags
    };
    let hooks_bound = quote! {
        #hooks_ident: evm2::interpreter::Hooks<
            #evm_types,
            <Self as evm2::interpreter::Hookable<#evm_types>>::Base,
        >
    };
    let (hookable, logic, logic_const) = if instruction_attrs.no_stack_preamble {
        // A body without hook points runs the same with hooks, so call the stack handler, unless
        // it would access the split-off gas through the state.
        let run_body = if has_hooks || instruction_attrs.dynamic_gas {
            quote! {
                #hooked_cx_setup
                #hooked_body
            }
        } else {
            quote! {
                <Self as evm2::interpreter::private::Instruction<#evm_types>>::execute(
                    &mut *__evm2_cx.pc,
                    stack,
                    &mut *__evm2_cx.state,
                )
            }
        };
        let hookable = quote! {
            type Inputs = [evm2::interpreter::Word; 0];
            type Outputs = [evm2::interpreter::Word; 0];
            type Base = Self;

            #[inline(always)]
            #[allow(unused_mut, unused_variables)]
            fn execute_hooked<#hooks_bound>(
                __evm2_pc: &mut evm2::interpreter::Pc,
                __evm2_stack: evm2::interpreter::StackMut<'_>,
                __evm2_state: &mut evm2::interpreter::InterpreterState<'_, '_, #evm_types>,
            ) -> evm2::interpreter::Result {
                evm2::interpreter::private::run_hooked_on_stack::<#evm_types, Self, #hooks_ident>(
                    __evm2_pc,
                    __evm2_stack,
                    __evm2_state,
                    |__evm2_cx, mut stack| {
                        #run_body
                    },
                )
            }

            fn logic_hooked<#hooks_bound>(
                _: &mut evm2::interpreter::GasInstructionCx<'_, '_, '_, #evm_types>,
                _: Self::Inputs,
            ) -> evm2::interpreter::Result<Self::Outputs> {
                unreachable!("`no_stack_preamble` instructions have no logic")
            }
        };
        (hookable, None, None)
    } else {
        let (input_count, output_count) = (inputs.len(), outputs.len());
        let slot_count = input_count.max(output_count);
        let hookable = quote! {
            type Inputs = [evm2::interpreter::Word; #input_count];
            type Outputs = [evm2::interpreter::Word; #output_count];
            type Base = Self;

            #[inline(always)]
            fn execute_hooked<#hooks_bound>(
                __evm2_pc: &mut evm2::interpreter::Pc,
                __evm2_stack: evm2::interpreter::StackMut<'_>,
                __evm2_state: &mut evm2::interpreter::InterpreterState<'_, '_, #evm_types>,
            ) -> evm2::interpreter::Result {
                evm2::interpreter::private::execute_through_logic::<#evm_types, Self, #hooks_ident>(
                    __evm2_pc,
                    __evm2_stack,
                    __evm2_state,
                )
            }

            #[inline(always)]
            #[allow(unused_mut, unused_variables)]
            fn logic_hooked<#hooks_bound>(
                __evm2_cx: &mut evm2::interpreter::GasInstructionCx<'_, '_, '_, #evm_types>,
                __evm2_inputs: Self::Inputs,
            ) -> evm2::interpreter::Result<Self::Outputs> {
                evm2::interpreter::private::run_hooked_on_slots::<#evm_types, Self, #hooks_ident, #slot_count>(
                    __evm2_cx,
                    __evm2_inputs,
                    |__evm2_cx, ptr| {
                        #hooked_cx_setup
                        #stack_bindings
                        #hooked_body
                    },
                )
            }
        };
        let logic = quote! {
            impl #struct_generics evm2::interpreter::InstructionLogic<#evm_types>
                for #ident #type_generics
            #where_clause
            {
            }
        };
        let logic_const = quote! {
            const SLOT_LOGIC: Option<evm2::interpreter::SlotLogic<#evm_types>> =
                Some(evm2::interpreter::SlotLogic::new::<Self, ()>());
        };
        // Slot logic carries no flags, so instructions that run child messages get none.
        (hookable, Some(logic), (!instruction_attrs.hooked).then_some(logic_const))
    };
    let (hookable, logic, logic_const) = if instruction_attrs.moves_pc {
        (None, None, None)
    } else {
        let hookable = quote! {
            impl #struct_generics evm2::interpreter::Hookable<#evm_types> for #ident #type_generics
            #where_clause
            {
                #hookable
            }
        };
        (Some(hookable), logic, logic_const)
    };
    quote! {
        #(#fn_attrs)*
        #[allow(non_camel_case_types)]
        #vis struct #ident #struct_generics(
            core::marker::PhantomData<fn() -> #evm_types>
        ) #where_clause;

        impl #struct_generics evm2::interpreter::private::Instruction<#evm_types> for #ident #type_generics
        #where_clause
        {
            const FLAGS: evm2::interpreter::private::InstructionFlags = #flags;

            #logic_const

            #[inline]
            fn execute(
                __evm2_pc: &mut evm2::interpreter::Pc,
                mut stack: evm2::interpreter::StackMut<'_>,
                __evm2_state: &mut evm2::interpreter::InterpreterState<'_, '_, #evm_types>,
            ) -> evm2::interpreter::Result {
                evm2::asm_comment!(#asm_comment);
                #cx_setup
                #stack_setup
                #body
            }
        }

        #hookable

        #logic
    }
}

fn generic_param_ident(param: &GenericParam) -> TokenStream2 {
    match param {
        GenericParam::Type(param) => {
            let ident = &param.ident;
            quote! { #ident }
        }
        GenericParam::Lifetime(param) => {
            let lifetime = &param.lifetime;
            quote! { #lifetime }
        }
        GenericParam::Const(param) => {
            let ident = &param.ident;
            quote! { #ident }
        }
    }
}

const fn is_infer(ty: &Type) -> bool {
    matches!(ty, Type::Infer(TypeInfer { .. }))
}

fn is_word_slice(ty: &Type) -> bool {
    let Type::Slice(TypeSlice { elem, .. }) = ty else {
        return false;
    };
    let Type::Path(TypePath { path, .. }) = &**elem else {
        return false;
    };
    path.get_ident().is_some_and(|ident| ident == "Word")
}

fn parse_return(output: ReturnType) -> syn::Result<Vec<Ident>> {
    let ReturnType::Type(_, ty) = output else {
        return Ok(Vec::new());
    };
    let unsupported = |ty: &dyn quote::ToTokens| {
        syn::Error::new_spanned(
            ty,
            "unsupported #[instruction] return type; use `-> out`, `-> Result`, or `-> Result<out>`",
        )
    };
    let Type::Path(TypePath { path, .. }) = &*ty else {
        return Err(unsupported(&ty));
    };
    let Some(segment) = path.segments.last() else {
        return Err(unsupported(&ty));
    };
    if segment.ident != "Result" {
        return Ok(vec![path.get_ident().cloned().ok_or_else(|| unsupported(&ty))?]);
    }
    match &segment.arguments {
        PathArguments::None => Ok(Vec::new()),
        PathArguments::AngleBracketed(AngleBracketedGenericArguments { args, .. }) => {
            if let Some(extra) = args.iter().nth(1) {
                return Err(syn::Error::new_spanned(extra, "multiple outputs not supported"));
            }
            args.iter().map(|arg| generic_ident(arg).ok_or_else(|| unsupported(arg))).collect()
        }
        PathArguments::Parenthesized(_) => Err(unsupported(&ty)),
    }
}

fn generic_ident(arg: &GenericArgument) -> Option<Ident> {
    let GenericArgument::Type(Type::Path(TypePath { path, .. })) = arg else {
        return None;
    };
    path.get_ident().cloned()
}

fn body(stmts: Vec<Stmt>, allow_final_result: bool) -> TokenStream2 {
    if allow_final_result && matches!(stmts.last(), Some(Stmt::Expr(_, None))) {
        quote! { #(#stmts)* }
    } else {
        let stmts = stmts.into_iter().map(|stmt| match stmt {
            Stmt::Expr(expr, None) => quote! { #expr; },
            stmt => quote! { #stmt },
        });
        quote! {
            #(#stmts)*
            Ok(())
        }
    }
}

fn stack_setup(inputs: &[Pat], outputs: &[Ident]) -> TokenStream2 {
    let input_count = inputs.len();
    let output_count = outputs.len();

    quote! {
        let ptr = evm2::interpreter::private::instr_stack_setup(
            &mut stack,
            #input_count,
            #output_count,
        )?;
    }
}

/// Rewrites `hook!()` in an instruction body to the hook points type `points`, and
/// `out.write(x)` and `out.write_u64(x)` on `outputs` to the `WordExt` stack writes when `stack`
/// is set, or to plain assignments in the logic. Sets `has_hooks` when the body has a `hook!()`.
///
/// The stack writes store a whole word at once, so the next instruction's load of it forwards from
/// the store. Instruction logic runs on words its caller may keep in registers, where those stores
/// would force each word through memory. Both paths name the write explicitly, so a `write`
/// method from another trait in scope cannot make them differ.
fn rewrite_body(
    body: TokenStream2,
    points: &TokenStream2,
    outputs: &[Ident],
    stack: bool,
    has_hooks: &mut bool,
) -> TokenStream2 {
    let mut out = Vec::new();
    let mut tokens = body.into_iter();
    while let Some(token) = tokens.next() {
        // A field or method is not a hook point or an output.
        let after_dot = matches!(out.last(), Some(TokenTree::Punct(dot)) if dot.as_char() == '.');
        match token {
            TokenTree::Ident(ident) if ident == "hook" && !after_dot => {
                let mut rest = tokens.clone();
                let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(args))) =
                    (rest.next(), rest.next())
                else {
                    out.push(TokenTree::Ident(ident));
                    continue;
                };
                if bang.as_char() != '!' {
                    out.push(TokenTree::Ident(ident));
                    continue;
                }
                tokens = rest;
                *has_hooks = true;
                if args.stream().is_empty() {
                    out.extend(points.clone());
                } else {
                    out.extend(
                        syn::Error::new(args.span(), "expected `hook!()`").to_compile_error(),
                    );
                }
            }
            TokenTree::Ident(ident) if outputs.contains(&ident) && !after_dot => {
                let mut rest = tokens.clone();
                let rewritten = match (rest.next(), rest.next(), rest.next()) {
                    (
                        Some(TokenTree::Punct(dot)),
                        Some(TokenTree::Ident(method)),
                        Some(TokenTree::Group(args)),
                    ) if dot.as_char() == '.'
                        && args.delimiter() == Delimiter::Parenthesis
                        && (method == "write" || method == "write_u64") =>
                    {
                        // The argument may end with a comma, which an assignment cannot take.
                        let mut args = args.stream().into_iter().collect::<Vec<_>>();
                        if matches!(args.last(), Some(TokenTree::Punct(comma)) if comma.as_char() == ',')
                        {
                            args.pop();
                        }
                        let args = rewrite_body(
                            args.into_iter().collect(),
                            points,
                            outputs,
                            stack,
                            has_hooks,
                        );
                        let write = match (stack, method == "write") {
                            (true, true) => quote! { evm2::utils::WordExt::write(#ident, #args) },
                            (true, false) => {
                                quote! { evm2::utils::WordExt::write_u64(#ident, #args) }
                            }
                            (false, true) => quote! { *#ident = (#args) },
                            (false, false) => quote! {
                                *#ident = {
                                    let __evm2_value: u64 = #args;
                                    evm2::interpreter::Word::from(__evm2_value)
                                }
                            },
                        };
                        // The check keeps a shadowing binding of another type from changing what
                        // the write does.
                        Some(quote! {{
                            evm2::interpreter::private::assert_output_word(&#ident);
                            #write;
                        }})
                    }
                    _ => None,
                };
                match rewritten {
                    Some(rewritten) => {
                        tokens = rest;
                        out.extend(rewritten);
                    }
                    None => out.push(TokenTree::Ident(ident)),
                }
            }
            TokenTree::Group(group) => {
                // Macro arguments keep their output writes, so the macro sees the same tokens as
                // in the stack handler.
                let in_macro = matches!(
                    out.as_slice(),
                    [.., TokenTree::Ident(_), TokenTree::Punct(bang)] if bang.as_char() == '!'
                );
                let outputs = if in_macro { &[] } else { outputs };
                let mut new = Group::new(
                    group.delimiter(),
                    rewrite_body(group.stream(), points, outputs, stack, has_hooks),
                );
                new.set_span(group.span());
                out.push(TokenTree::Group(new));
            }
            token => out.push(token),
        }
    }
    out.into_iter().collect()
}

fn stack_bindings(inputs: &[Pat], outputs: &[Ident]) -> TokenStream2 {
    let count = inputs.len().max(outputs.len());
    let mut bindings = Vec::with_capacity(count);
    for i in 0..count {
        let input = inputs.iter().rev().nth(i);
        let output = outputs.iter().rev().nth(i);
        let binding = match (input, output) {
            (Some(Pat::Wild(_)), None) => TokenStream2::new(),
            (Some(Pat::Wild(_)), Some(output)) | (None, Some(output)) => {
                output_binding(output, stack_slot_ptr(i, output.span()))
            }
            (Some(input), None) => input_binding(input, stack_slot_ptr(i, input.span())),
            (Some(input), Some(output)) => {
                if simple_ident(input).is_some_and(|input| input == *output) {
                    output_binding(output, stack_slot_ptr(i, output.span()))
                } else {
                    let output_binding = output_binding(output, stack_slot_ptr(i, output.span()));
                    let input_binding = input_reborrow_binding(input, output);
                    quote! {
                        #output_binding
                        #input_binding
                    }
                }
            }
            (None, None) => TokenStream2::new(),
        };
        bindings.push(binding);
    }

    quote! {
        #(#bindings)*
    }
}

fn output_binding(output: &Ident, ptr: TokenStream2) -> TokenStream2 {
    let span = output.span();
    quote_spanned! {
        span=> let #output = unsafe { &mut *#ptr };
    }
}

fn input_binding(input: &Pat, ptr: TokenStream2) -> TokenStream2 {
    let span = input.span();
    quote_spanned! {
        span=> let #input = unsafe { &*#ptr };
    }
}

fn input_reborrow_binding(input: &Pat, output: &Ident) -> TokenStream2 {
    let span = input.span();
    quote_spanned! {
        span=> let #input = &*#output;
    }
}

fn stack_slot_ptr(i: usize, span: proc_macro2::Span) -> TokenStream2 {
    if i == 0 {
        quote_spanned! { span=> ptr }
    } else {
        quote_spanned! { span=> ptr.add(#i) }
    }
}

fn simple_ident(input: &Pat) -> Option<Ident> {
    let Pat::Ident(PatIdent { by_ref: None, mutability: None, ident, subpat: None, .. }) = input
    else {
        return None;
    };
    Some(ident.clone())
}
