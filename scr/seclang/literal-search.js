/** Build one conservative matcher shared by every regex literal prefilter in a policy. */
export function createRequiredLiteralMatcher(fastRegexes) {
    const termIds = new Map();
    for (const fastRegex of fastRegexes) {
        const terms = [
            ...(fastRegex.requiredLiterals ?? []),
            ...(fastRegex.requiredLiteralGroups ?? []).flat(),
            ...(fastRegex.requiredLiteralAlternatives ?? []).flat(2),
        ];
        if (!terms.length)
            continue;
        const ids = terms.map((term) => {
            const normalized = term.toLowerCase();
            let id = termIds.get(normalized);
            if (id === undefined) {
                id = termIds.size;
                termIds.set(normalized, id);
            }
            return id;
        });
        fastRegex.requiredLiteralIds = [...new Set(ids)];
        fastRegex.requiredLiteralGroupIds = fastRegex.requiredLiteralGroups?.map((group) => [...new Set(group.map((term) => termIds.get(term.toLowerCase())))]);
        fastRegex.requiredLiteralAlternativeIds = fastRegex.requiredLiteralAlternatives?.map((branch) => branch.map((group) => [...new Set(group.map((term) => termIds.get(term.toLowerCase())))]));
    }
    if (!termIds.size)
        return undefined;
    const nodes = [{ edges: new Map(), failure: 0, outputs: [] }];
    for (const [term, id] of termIds) {
        let state = 0;
        for (let index = 0; index < term.length; index++) {
            const code = term.charCodeAt(index);
            if (code > 0x7f)
                continue;
            let next = nodes[state].edges.get(code);
            if (next === undefined) {
                next = nodes.length;
                nodes[state].edges.set(code, next);
                nodes.push({ edges: new Map(), failure: 0, outputs: [] });
            }
            state = next;
        }
        nodes[state].outputs.push(id);
    }
    // Uint16 transitions keep the dense ASCII DFA compact. If the policy exceeds
    // this bound, regexes safely keep using their original native prefilters.
    if (nodes.length > 0xffff)
        return undefined;
    const order = [0];
    for (const child of nodes[0].edges.values())
        order.push(child);
    for (let position = 1; position < order.length; position++) {
        const state = order[position];
        const node = nodes[state];
        const fallbackOutputs = nodes[node.failure].outputs;
        if (fallbackOutputs.length) {
            const known = new Set(node.outputs);
            for (const id of fallbackOutputs)
                if (!known.has(id))
                    node.outputs.push(id);
        }
        for (const [code, child] of node.edges) {
            let failure = node.failure;
            while (failure && !nodes[failure].edges.has(code))
                failure = nodes[failure].failure;
            nodes[child].failure = nodes[failure].edges.get(code) ?? 0;
            order.push(child);
        }
    }
    const transitions = new Uint16Array(nodes.length * 128);
    for (const [code, child] of nodes[0].edges)
        transitions[code] = child;
    for (let position = 1; position < order.length; position++) {
        const state = order[position];
        const node = nodes[state];
        const row = state * 128;
        const fallbackRow = node.failure * 128;
        for (let code = 0; code < 128; code++) {
            const child = node.edges.get(code);
            transitions[row + code] =
                child === undefined ? transitions[fallbackRow + code] : child;
        }
    }
    const outputOffsets = new Uint32Array(nodes.length + 1);
    const outputIds = [];
    for (let state = 0; state < nodes.length; state++) {
        outputOffsets[state] = outputIds.length;
        outputIds.push(...nodes[state].outputs);
    }
    outputOffsets[nodes.length] = outputIds.length;
    const outputs = Uint32Array.from(outputIds);
    const wordCount = Math.ceil(termIds.size / 32);
    const outputSeen = new Uint32Array(nodes.length);
    let scanGeneration = 0;
    return {
        termCount: termIds.size,
        stateCount: nodes.length,
        terms: [...termIds.keys()],
        scan(value) {
            const hits = new Uint32Array(wordCount);
            scanGeneration = (scanGeneration + 1) >>> 0;
            if (scanGeneration === 0) {
                outputSeen.fill(0);
                scanGeneration = 1;
            }
            const generation = scanGeneration;
            let state = 0;
            let hasUppercase = false;
            const record = (nextState) => {
                if (outputSeen[nextState] === generation)
                    return;
                for (let output = outputOffsets[nextState]; output < outputOffsets[nextState + 1]; output++) {
                    const id = outputs[output];
                    const word = id >>> 5;
                    hits[word] = hits[word] | (1 << (id & 31));
                }
                outputSeen[nextState] = generation;
            };
            const advanceRepeated = (code, count) => {
                const seen = new Map([[state, 0]]);
                let consumed = 0;
                while (consumed < count) {
                    state = transitions[state * 128 + code];
                    consumed++;
                    record(state);
                    const previous = seen.get(state);
                    if (previous !== undefined) {
                        const cycleLength = consumed - previous;
                        consumed += Math.floor((count - consumed) / cycleLength) * cycleLength;
                    }
                    else {
                        seen.set(state, consumed);
                    }
                }
            };
            let index = 0;
            let rawCode = value.length ? value.charCodeAt(0) : 0;
            while (index < value.length) {
                if (rawCode > 0x7f)
                    return { ascii: false };
                let code = rawCode;
                if (code >= 0x41 && code <= 0x5a) {
                    code += 0x20;
                    hasUppercase = true;
                }
                let runEnd = index + 1;
                let nextRawCode = runEnd < value.length ? value.charCodeAt(runEnd) : -1;
                while (nextRawCode === rawCode) {
                    runEnd++;
                    nextRawCode = runEnd < value.length ? value.charCodeAt(runEnd) : -1;
                }
                const runLength = runEnd - index;
                if (runLength >= 32) {
                    advanceRepeated(code, runLength);
                    index = runEnd;
                    rawCode = nextRawCode;
                    continue;
                }
                for (let count = 0; count < runLength; count++) {
                    state = transitions[state * 128 + code];
                    record(state);
                }
                index = runEnd;
                rawCode = nextRawCode;
            }
            return { ascii: true, hasUppercase, hits };
        },
    };
}
