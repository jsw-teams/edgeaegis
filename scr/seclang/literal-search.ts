import type { FastRegex } from "./regex-fast.js";

export type RequiredLiteralScan = {
  ascii: boolean;
  hasUppercase?: boolean;
  hits?: Uint32Array;
};

export type RequiredLiteralMatcher = {
  termCount: number;
  stateCount: number;
  terms: readonly string[];
  plan: RequiredLiteralMatcherPlan;
  scan(value: string): RequiredLiteralScan;
};

export type RequiredLiteralMatcherPlan = {
  terms: readonly string[];
  stateCount: number;
  edgeOffsets: Uint32Array;
  edgeChars: Uint8Array;
  edgeTargets: Uint16Array;
  failures: Uint16Array;
  outputOffsets: Uint32Array;
  outputIds: Uint32Array;
  bindings: ReadonlyMap<string, RequiredLiteralMatcherBinding>;
};

export type RequiredLiteralMatcherBinding = {
  ids: readonly number[];
  groupIds?: readonly (readonly number[])[];
  alternativeIds?: readonly (readonly (readonly number[])[])[];
};

type TrieNode = {
  edges: Map<number, number>;
  failure: number;
  outputs: number[];
};

// Runtime arrays are isolate-local and contain a synchronous scratch buffer.
// Reuse the same matcher for inspectors built from the same immutable plan so
// multiple virtual hosts in one isolate do not rebuild the dense DFA tables.
const matcherByPlan = new WeakMap<RequiredLiteralMatcherPlan, RequiredLiteralMatcher>();

/** Build one conservative matcher shared by every regex literal prefilter in a policy. */
export function createRequiredLiteralMatcher(
  fastRegexes: FastRegex[],
  precomputedPlan?: RequiredLiteralMatcherPlan,
): RequiredLiteralMatcher | undefined {
  if (precomputedPlan && validPlan(precomputedPlan)) {
    if (attachPrecomputedLiteralIds(fastRegexes, precomputedPlan.bindings)) {
      let matcher = matcherByPlan.get(precomputedPlan);
      if (!matcher) {
        matcher = createMatcher(precomputedPlan);
        matcherByPlan.set(precomputedPlan, matcher);
      }
      return matcher;
    }
    // A custom rule set can share this module but cannot use a different
    // policy's automaton. Rebuild its exact matcher from the local rules.
  }

  const termIds = new Map<string, number>();
  if (!attachLiteralIds(fastRegexes, termIds)) return undefined;

  const nodes: TrieNode[] = [{ edges: new Map(), failure: 0, outputs: [] }];
  for (const [term, id] of termIds) {
    let state = 0;
    for (let index = 0; index < term.length; index++) {
      const code = term.charCodeAt(index);
      if (code > 0x7f) continue;
      let next = nodes[state]!.edges.get(code);
      if (next === undefined) {
        next = nodes.length;
        nodes[state]!.edges.set(code, next);
        nodes.push({ edges: new Map(), failure: 0, outputs: [] });
      }
      state = next;
    }
    nodes[state]!.outputs.push(id);
  }

  // Uint16 transitions keep the dense ASCII DFA compact. If the policy exceeds
  // this bound, regexes safely keep using their original native prefilters.
  if (nodes.length > 0xffff) return undefined;

  const order = [0];
  for (const child of nodes[0]!.edges.values()) order.push(child);
  for (let position = 1; position < order.length; position++) {
    const state = order[position]!;
    const node = nodes[state]!;
    const fallbackOutputs = nodes[node.failure]!.outputs;
    if (fallbackOutputs.length) {
      const known = new Set(node.outputs);
      for (const id of fallbackOutputs) if (!known.has(id)) node.outputs.push(id);
    }
    for (const [code, child] of node.edges) {
      let failure = node.failure;
      while (failure && !nodes[failure]!.edges.has(code))
        failure = nodes[failure]!.failure;
      nodes[child]!.failure = nodes[failure]!.edges.get(code) ?? 0;
      order.push(child);
    }
  }

  const edgeOffsets = new Uint32Array(nodes.length + 1);
  const edgeChars: number[] = [];
  const edgeTargets: number[] = [];
  const failures = new Uint16Array(nodes.length);
  for (let state = 0; state < nodes.length; state++) {
    edgeOffsets[state] = edgeChars.length;
    failures[state] = nodes[state]!.failure;
    const edges = [...nodes[state]!.edges].sort(([left], [right]) => left - right);
    for (const [code, target] of edges) {
      edgeChars.push(code);
      edgeTargets.push(target);
    }
  }
  edgeOffsets[nodes.length] = edgeChars.length;

  const outputOffsets = new Uint32Array(nodes.length + 1);
  const outputIds: number[] = [];
  for (let state = 0; state < nodes.length; state++) {
    outputOffsets[state] = outputIds.length;
    outputIds.push(...nodes[state]!.outputs);
  }
  outputOffsets[nodes.length] = outputIds.length;
  const plan: RequiredLiteralMatcherPlan = {
    terms: [...termIds.keys()],
    stateCount: nodes.length,
    edgeOffsets,
    edgeChars: Uint8Array.from(edgeChars),
    edgeTargets: Uint16Array.from(edgeTargets),
    failures,
    outputOffsets,
    outputIds: Uint32Array.from(outputIds),
    bindings: collectBindings(fastRegexes),
  };
  return createMatcher(plan);
}

function validPlan(plan: RequiredLiteralMatcherPlan): boolean {
  return Number.isSafeInteger(plan.stateCount) && plan.stateCount > 0 && plan.stateCount <= 0xffff &&
    Array.isArray(plan.terms) && plan.terms.length > 0 &&
    plan.edgeOffsets instanceof Uint32Array && plan.edgeOffsets.length === plan.stateCount + 1 &&
    plan.edgeChars instanceof Uint8Array && plan.edgeTargets instanceof Uint16Array &&
    plan.edgeChars.length === plan.edgeTargets.length && plan.edgeOffsets[plan.stateCount] === plan.edgeChars.length &&
    plan.failures instanceof Uint16Array && plan.failures.length === plan.stateCount &&
    plan.outputOffsets instanceof Uint32Array && plan.outputOffsets.length === plan.stateCount + 1 &&
    plan.outputIds instanceof Uint32Array && plan.outputOffsets[plan.stateCount] === plan.outputIds.length &&
    plan.bindings instanceof Map;
}

function attachLiteralIds(
  fastRegexes: FastRegex[],
  termIds: Map<string, number>,
  requireExisting = false,
): boolean {
  let hasTerms = false;
  for (const fastRegex of fastRegexes) {
    const terms = [
      ...(fastRegex.requiredLiterals ?? []),
      ...(fastRegex.requiredLiteralGroups ?? []).flat(),
      ...(fastRegex.requiredLiteralAlternatives ?? []).flat(2),
    ];
    if (!terms.length) continue;
    hasTerms = true;
    const ids = terms.map((term) => {
      const normalized = term.toLowerCase();
      let id = termIds.get(normalized);
      if (id === undefined) {
        if (requireExisting) return -1;
        id = termIds.size;
        termIds.set(normalized, id);
      }
      return id;
    });
    if (ids.some((id) => id < 0)) return false;
    fastRegex.requiredLiteralIds = [...new Set(ids)];
    fastRegex.requiredLiteralGroupIds = fastRegex.requiredLiteralGroups?.map((group) =>
      [...new Set(group.map((term) => termIds.get(term.toLowerCase())!))],
    );
    fastRegex.requiredLiteralAlternativeIds = fastRegex.requiredLiteralAlternatives?.map((branch) =>
      branch.map((group) => [...new Set(group.map((term) => termIds.get(term.toLowerCase())!))]),
    );
  }
  return hasTerms && termIds.size > 0;
}

function attachPrecomputedLiteralIds(
  fastRegexes: FastRegex[],
  bindings: ReadonlyMap<string, RequiredLiteralMatcherBinding>,
): boolean {
  let hasTerms = false;
  for (const fastRegex of fastRegexes) {
    if (!fastRegex.usesHelpers) continue;
    hasTerms = true;
    if (typeof fastRegex.planSource !== "string") return false;
    const binding = bindings.get(fastRegex.planSource);
    if (!binding) return false;
    fastRegex.requiredLiteralIds = binding.ids as number[];
    fastRegex.requiredLiteralGroupIds = binding.groupIds as number[][] | undefined;
    fastRegex.requiredLiteralAlternativeIds = binding.alternativeIds as number[][][] | undefined;
  }
  return hasTerms;
}

function collectBindings(fastRegexes: FastRegex[]): Map<string, RequiredLiteralMatcherBinding> {
  const bindings = new Map<string, RequiredLiteralMatcherBinding>();
  for (const fastRegex of fastRegexes) {
    if (!fastRegex.requiredLiteralIds?.length || typeof fastRegex.planSource !== "string") continue;
    bindings.set(fastRegex.planSource, {
      ids: [...fastRegex.requiredLiteralIds],
      ...(fastRegex.requiredLiteralGroupIds
        ? { groupIds: fastRegex.requiredLiteralGroupIds.map((ids) => [...ids]) }
        : {}),
      ...(fastRegex.requiredLiteralAlternativeIds
        ? { alternativeIds: fastRegex.requiredLiteralAlternativeIds.map((branch) =>
          branch.map((ids) => [...ids])) }
        : {}),
    });
  }
  return bindings;
}

function createMatcher(plan: RequiredLiteralMatcherPlan): RequiredLiteralMatcher {
  const { terms, stateCount, edgeOffsets, edgeChars, edgeTargets, failures, outputOffsets, outputIds } = plan;
  const termCount = terms.length;
  const wordCount = Math.ceil(termCount / 32);
  const outputSeen = new Uint32Array(stateCount);
  const rootTransitions = new Uint16Array(128);
  for (let edge = edgeOffsets[0]!; edge < edgeOffsets[1]!; edge++)
    rootTransitions[edgeChars[edge]!] = edgeTargets[edge]!;
  const denseStateIndex = new Uint16Array(stateCount);
  denseStateIndex.fill(0xffff);
  let denseStateCount = 0;
  for (let state = 1; state < stateCount; state++)
    if (edgeOffsets[state + 1]! - edgeOffsets[state]! >= 4)
      denseStateIndex[state] = denseStateCount++;
  const denseTransitions = new Uint16Array(denseStateCount * 128);
  for (let state = 1; state < stateCount; state++) {
    const denseIndex = denseStateIndex[state]!;
    if (denseIndex === 0xffff) continue;
    const offset = edgeOffsets[state]!;
    const end = edgeOffsets[state + 1]!;
    for (let edge = offset; edge < end; edge++)
      denseTransitions[denseIndex * 128 + edgeChars[edge]!] = edgeTargets[edge]!;
  }
  let scanGeneration = 0;

  const advance = (current: number, code: number): number => {
    if (current === 0) return rootTransitions[code]!;
    const denseIndex = denseStateIndex[current]!;
    if (denseIndex !== 0xffff) return denseTransitions[denseIndex * 128 + code]!;
    let low = edgeOffsets[current]!;
    let high = edgeOffsets[current + 1]!;
    if (high - low === 1) return edgeChars[low] === code ? edgeTargets[low]! : 0;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (edgeChars[middle]! < code) low = middle + 1;
      else high = middle;
    }
    return low < edgeOffsets[current + 1]! && edgeChars[low] === code ? edgeTargets[low]! : 0;
  };

  const transition = (current: number, code: number): number => {
    let next = advance(current, code);
    while (!next && current) {
      current = failures[current]!;
      next = advance(current, code);
    }
    return next;
  };

  return {
    termCount,
    stateCount,
    terms,
    plan,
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
      const record = (nextState: number) => {
        if (outputSeen[nextState] === generation) return;
        for (
          let output = outputOffsets[nextState]!;
          output < outputOffsets[nextState + 1]!;
          output++
        ) {
          const id = outputIds[output]!;
          const word = id >>> 5;
          hits[word] = hits[word]! | (1 << (id & 31));
        }
        outputSeen[nextState] = generation;
      };
      const advanceRepeated = (code: number, count: number) => {
        const seen = new Map<number, number>([[state, 0]]);
        let consumed = 0;
        while (consumed < count) {
          state = transition(state, code);
          consumed++;
          record(state);
          const previous = seen.get(state);
          if (previous !== undefined) {
            const cycleLength = consumed - previous;
            consumed += Math.floor((count - consumed) / cycleLength) * cycleLength;
          } else {
            seen.set(state, consumed);
          }
        }
      };
      let index = 0;
      let rawCode = value.length ? value.charCodeAt(0) : 0;
      while (index < value.length) {
        if (rawCode > 0x7f) return { ascii: false };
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
          state = transition(state, code);
          record(state);
        }
        index = runEnd;
        rawCode = nextRawCode;
      }
      return { ascii: true, hasUppercase, hits };
    },
  };
}
