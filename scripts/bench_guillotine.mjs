// Called by the opt-in Criterion transaction benchmark. stdout is total elapsed ns.
import { readFileSync } from "node:fs";

const [sdk, path, name, spec, count] = process.argv.slice(2);
const { Address, Bytes, GuillotineEvm, U256 } = await import(sdk);
const expected = JSON.parse(readFileSync(0, "utf8"));
const suite = JSON.parse(readFileSync(path, "utf8"));
const unit = suite[name] ?? (Object.keys(suite).length === 1 && Object.values(suite)[0]);
if (!unit) throw Error(`missing fixture case ${name}`);
const revision = Object.keys(unit.post).find((key) => key.toUpperCase() === spec);
if (!revision) throw Error(`missing ${spec} post in ${name}`);
const { indexes } = unit.post[revision][0];
const { env, transaction: raw } = unit;
const word = (hex) => U256.fromBigInt(BigInt(hex));
const block = {
    number: BigInt(env.currentNumber), timestamp: BigInt(env.currentTimestamp),
    gasLimit: BigInt(env.currentGasLimit), coinbase: Address.fromHex(env.currentCoinbase),
    baseFee: BigInt(env.currentBaseFee ?? 0), difficulty: BigInt(env.currentDifficulty ?? 0),
    prevRandao: Bytes.fromHex(env.currentRandom ?? `0x${"00".repeat(32)}`), chainId: 1n,
};
// Match the legacy envelope in evm/fixture.rs, including the selected post indexes.
const tx = {
    txType: 0, from: Address.fromHex(raw.sender), to: raw.to ? Address.fromHex(raw.to) : null,
    gasLimit: BigInt(raw.gasLimit[indexes.gas]), nonce: BigInt(raw.nonce),
    gasPrice: word(raw.gasPrice ?? 0), value: word(raw.value[indexes.value]),
    input: Bytes.fromHex(raw.data[indexes.data]),
};
const accounts = Object.entries(unit.pre).map(([address, account]) => ({
    address: Address.fromHex(address), balance: word(account.balance), nonce: BigInt(account.nonce),
    code: Bytes.fromHex(account.code),
    storage: Object.entries(account.storage).map(([key, value]) => [word(key), word(value)]),
}));
let total = 0n;
for (let i = 0n; i < BigInt(count); ++i) {
    const evm = await GuillotineEvm.create(block, { hardfork: revision.toLowerCase() });
    try {
        for (const account of accounts) {
            await evm.setBalance(account.address, account.balance);
            await evm.setNonce(account.address, account.nonce);
            await evm.setCode(account.address, account.code);
            for (const [key, value] of account.storage) await evm.setStorage(account.address, key, value);
        }
        const start = process.hrtime.bigint();
        const result = await evm.executeTx(tx);
        total += process.hrtime.bigint() - start;
        const gas = result.getGasUsed(tx.gasLimit).toString();
        if (!result.success || gas !== expected.gas_used || result.output.toHex() !== expected.output) {
            throw Error(`${name} differs from evm2: success=${result.success} gas=${gas} output=${result.output.toHex()}`);
        }
    } finally {
        evm.dispose();
    }
}
console.log(total.toString());
