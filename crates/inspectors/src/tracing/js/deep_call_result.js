// The pinned Geth result method assembles the root and then calls this.finalize.
// Keep its root/error handling and use the original finalizer on one frame at a time.
(function (ctx, db, flat) {
    const raw = this.result.call({ callstack: this.callstack, finalize: call => call }, ctx, db);
    const frames = [];
    const append = call => {
        // The finalizer visits children recursively only if calls is defined.
        const frame = this.finalize({ ...call, calls: undefined });
        if (call.calls !== undefined) frame.calls = call.calls.slice();
        frames.push(frame);
        return frame;
    };
    const root = append(raw);
    for (let i = 0; i < frames.length; ++i) {
        const children = frames[i].calls;
        if (children === undefined) continue;
        // Not a loop statement: the runtime counts one iteration per frame, not per child.
        children.forEach((call, j) => {
            const index = frames.length;
            const child = append(call);
            // Indices keep JSON.stringify and serde's parser at constant depth.
            children[j] = flat ? index : child;
        });
    }
    return flat ? frames : root;
})
