//! JSON encoding for ordinary call trees recorded in execution order.

use super::{
    TracingInspector,
    types::{CallKind, CallTraceNode},
};
use alloc::vec::Vec;
use alloy_primitives::{U256, hex};
use alloy_rpc_types_trace::geth::CallConfig;
use evm2::{EvmFeatures, TxResultExt};

fn append_data(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(b"\"0x");
    let start = out.len();
    out.resize(start + bytes.len() * 2, 0);
    hex::encode_to_slice(bytes, &mut out[start..]).unwrap();
    out.push(b'"');
}

fn append_u64(out: &mut Vec<u8>, n: u64) {
    append_quantity(out, b"\"0x", n);
}

/// Appends a signed quantity, such as Parity's `stateGasUsed`: `"-0x5"` for -5.
fn append_i64(out: &mut Vec<u8>, n: i64) {
    append_quantity(out, if n < 0 { b"\"-0x" } else { b"\"0x" }, n.unsigned_abs());
}

fn append_quantity(out: &mut Vec<u8>, prefix: &[u8], mut n: u64) {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut digits = [0; 16];
    let mut i = 16;
    loop {
        i -= 1;
        digits[i] = HEX[(n & 15) as usize];
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(prefix);
    out.extend_from_slice(&digits[i..]);
    out.push(b'"');
}

fn value(out: &mut Vec<u8>, v: U256) {
    if let Ok(n) = u64::try_from(v) {
        append_u64(out, n);
    } else {
        serde_json::to_writer(out, &v).unwrap();
    }
}

fn geth_node(nodes: &[CallTraceNode], idx: usize, root_gas: u64, out: &mut Vec<u8>) {
    let n = &nodes[idx];
    let t = &n.trace;
    out.extend_from_slice(br#"{"from":"#);
    append_data(out, t.caller.as_slice());
    out.extend_from_slice(br#","gas":"#);
    append_u64(out, t.gas_limit);
    out.extend_from_slice(br#","gasUsed":"#);
    append_u64(out, if idx == 0 { root_gas } else { t.gas_used });
    out.extend_from_slice(br#","to":"#);
    append_data(out, t.address.as_slice());
    out.extend_from_slice(br#","input":"#);
    append_data(out, &t.data);
    if !t.output.is_empty() {
        out.extend_from_slice(br#","output":"#);
        append_data(out, &t.output);
    }
    for (i, &j) in n.children.iter().enumerate() {
        out.extend_from_slice(if i == 0 { br#","calls":["# } else { b"," });
        geth_node(nodes, j, root_gas, out);
    }
    if !n.children.is_empty() {
        out.push(b']');
    }
    if !t.kind.is_static_call() {
        out.extend_from_slice(br#","value":"#);
        value(out, t.value);
    }
    out.extend_from_slice(br#","type":""#);
    out.extend_from_slice(t.kind.to_str().as_bytes());
    out.extend_from_slice(br#""}"#);
}

fn parity_node(
    nodes: &[CallTraceNode],
    idx: usize,
    root_gas: u64,
    path: &mut Vec<usize>,
    out: &mut Vec<u8>,
) {
    let n = &nodes[idx];
    let t = &n.trace;
    out.extend_from_slice(br#"{"type":"call","action":{"from":"#);
    append_data(out, t.caller.as_slice());
    out.extend_from_slice(br#","callType":""#);
    out.extend_from_slice(match t.kind {
        CallKind::Call => b"call",
        CallKind::DelegateCall => b"delegatecall",
        CallKind::StaticCall => b"staticcall",
        CallKind::CallCode => b"callcode",
        _ => unreachable!(),
    });
    out.extend_from_slice(br#"","gas":"#);
    append_u64(out, t.gas_limit);
    if let Some(reservoir) = t.state_gas_reservoir {
        out.extend_from_slice(br#","stateGasReservoir":"#);
        append_u64(out, reservoir);
    }
    out.extend_from_slice(br#","input":"#);
    append_data(out, &t.data);
    out.extend_from_slice(br#","to":"#);
    append_data(out, t.address.as_slice());
    out.extend_from_slice(br#","value":"#);
    value(out, t.value);
    out.extend_from_slice(br#"},"result":{"gasUsed":"#);
    // The root reports the transaction gas used, as the builder overrides it.
    append_u64(out, if idx == 0 { root_gas } else { n.parity_gas_used() });
    if let Some(state_gas_used) = n.parity_state_gas_used() {
        out.extend_from_slice(br#","stateGasUsed":"#);
        append_i64(out, state_gas_used);
    }
    out.extend_from_slice(br#","output":"#);
    append_data(out, &t.output);
    out.extend_from_slice(br#"},"subtraces":"#);
    serde_json::to_writer(&mut *out, &n.children.len()).unwrap();
    out.extend_from_slice(br#","traceAddress":"#);
    serde_json::to_writer(&mut *out, &path).unwrap();
    out.push(b'}');
    for (i, &j) in n.children.iter().enumerate() {
        out.push(b',');
        path.push(i);
        parity_node(nodes, j, root_gas, path, out);
        path.pop();
    }
}

fn encode(nodes: &[CallTraceNode], root_gas: u64, parity: bool) -> Option<Vec<u8>> {
    // The public arena can be edited. The typed Geth builder follows parent links in
    // insertion order. Require the child lists to describe that same tree before using them.
    let mut children = 0;
    for (index, node) in nodes.iter().enumerate() {
        let trace = &node.trace;
        if !trace.success
            || trace.is_error()
            || trace.depth > 64
            || node.is_selfdestruct()
            || !matches!(
                trace.kind,
                CallKind::Call | CallKind::StaticCall | CallKind::DelegateCall | CallKind::CallCode
            )
            || (parity && index != 0 && node.is_precompile() && trace.value.is_zero())
            || ((index == 0) != node.parent.is_none())
        {
            return None;
        }
        let mut previous = index;
        for &child in &node.children {
            let next = nodes.get(child)?;
            if child <= previous
                || next.parent != Some(index)
                || next.trace.depth != trace.depth + 1
            {
                return None;
            }
            previous = child;
        }
        children += node.children.len();
    }
    if nodes.len().checked_sub(1) != Some(children) {
        return None;
    }
    let mut out = Vec::with_capacity(nodes.len() * 512);
    if parity {
        out.push(b'[');
        parity_node(nodes, 0, root_gas, &mut Vec::new(), &mut out);
        out.push(b']');
    } else {
        geth_node(nodes, 0, root_gas, &mut out);
    }
    Some(out)
}

impl TracingInspector {
    /// Serializes the recorded Geth call trace, taking the root frame's gas used from the
    /// transaction result.
    ///
    /// The bytes equal the serialized output of
    /// [`GethTraceBuilder::geth_call_traces_with_result_gas`](super::GethTraceBuilder::geth_call_traces_with_result_gas).
    pub fn geth_call_trace_json<E>(&self, config: CallConfig, result: &TxResultExt<E>) -> Vec<u8> {
        if !config.only_top_call.unwrap_or_default()
            && !config.with_log.unwrap_or_default()
            && !self.features.contains(EvmFeatures::EIP8037)
            && let Some(bytes) = encode(self.traces().nodes(), result.tx_gas_used(), false)
        {
            return bytes;
        }
        serde_json::to_vec(&self.geth_builder().geth_call_traces_with_result_gas(config, result))
            .expect("a Geth call frame serializes to JSON")
    }

    /// Serializes the Parity transaction call list with the supplied root transaction gas used.
    pub fn into_parity_call_trace_json(self, gas_used: u64) -> Vec<u8> {
        if let Some(bytes) = encode(self.traces().nodes(), gas_used, true) {
            return bytes;
        }
        let iter = self
            .into_parity_builder()
            .with_transaction_gas_used(gas_used)
            .into_transaction_traces_iter();
        let mut buf = Vec::new();
        buf.push(b'[');
        for (i, trace) in iter.enumerate() {
            if i != 0 {
                buf.push(b',');
            }
            serde_json::to_writer(&mut buf, &trace)
                .expect("a Parity transaction trace serializes to JSON");
        }
        buf.push(b']');
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(parent: Option<usize>, children: &[usize], depth: u16) -> CallTraceNode {
        let mut node = CallTraceNode { parent, children: children.to_vec(), ..Default::default() };
        node.trace.success = true;
        node.trace.depth = depth;
        node
    }

    #[test]
    fn only_bounded_consistent_call_trees_are_written_directly() {
        let nodes = [node(None, &[1, 2], 0), node(Some(0), &[], 1), node(Some(0), &[], 1)];
        for parity in [false, true] {
            assert!(encode(&nodes, 0, parity).is_some());
        }

        let mut deep = nodes.clone();
        deep[2].trace.depth = 2;
        let mut too_deep = nodes;
        too_deep[0].trace.depth = 65;
        too_deep[1].trace.depth = 66;
        too_deep[2].trace.depth = 66;
        for edited in [deep, too_deep] {
            assert!(encode(&edited, 0, false).is_none());
        }
    }
}
