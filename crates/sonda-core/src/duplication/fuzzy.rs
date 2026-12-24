//! Opt-in deterministic fuzzy near-duplicate detection (ADR-0042).
//!
//! Exact duplicates are found first by `super::detect`; this pass masks their
//! copy token ranges (original spans stay available), winnows normalized
//! k-grams into anchors, extends exact seeds, chains nearby seeds, and
//! verifies each chain with a bounded normalized-token LCS. Every reported
//! score comes from that verified alignment, never from the fingerprints.

use super::{Duplication, Span};
use crate::analysis::Token;
use std::cmp::Reverse;
use std::collections::{BTreeSet, VecDeque};

const MAX_ANCHOR_SAMPLE: usize = 64;
const MAX_BLOCK_TOKENS: usize = 2_000;
const MAX_CHAIN_GAP: usize = 256;
const MAX_EXPLORATION_WORK: u64 = 16_000_000;
const MAX_VERIFICATION_CELLS: u64 = 10_000_000;
const WINNOW_K: usize = 5;
const WINNOW_W: usize = 20;
const BASE: u64 = 0x0000_0100_0000_01b3;
/// Groups up to this size generate every pair; larger groups pair members
/// with their leader, so one common anchor cannot consume the pair budget.
const MAX_ALL_PAIRS_GROUP: usize = 8;
/// Length of the normalized n-grams compared by the uniqueness filter.
const UNIQUE_GRAM_LEN: usize = 5;

/// One verified fuzzy block. `similarity_bps` is the canonical integer score
/// in `0..=10000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzyBlock {
    pub original: Span,
    pub copy: Span,
    pub similarity_bps: u32,
}

/// Fuzzy results, with line sets already excluding exact-covered lines.
#[derive(Debug, Default)]
pub struct FuzzyDuplication {
    pub lines: Vec<BTreeSet<usize>>,
    pub blocks: Vec<FuzzyBlock>,
    /// Deterministic cap notices for the report's diagnostic warnings.
    pub warnings: Vec<String>,
}

/// The percentage shown for a basis-points score: one helper for JSON, text
/// and SARIF, so they always agree.
pub fn similarity_percent(similarity_bps: u32) -> f64 {
    f64::from(similarity_bps) / 100.0
}

/// Thresholds and policies for a fuzzy pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzyOptions {
    pub min_tokens: usize,
    pub min_lines: usize,
    pub min_similarity_bps: u32,
    pub same_file: bool,
    pub min_distinct_tokens: usize,
    pub min_unique_gram_bps: u32,
}

pub fn detect_fuzzy(
    files: &[&[Token]],
    exact: &Duplication,
    opts: FuzzyOptions,
) -> FuzzyDuplication {
    let mask = Mask::new(files, exact);
    let (k, w) = winnowing_params(opts.min_tokens);
    let anchors = collect_anchors(files, &mask, k, w);
    let mut caps = Caps::default();
    let seeds = explore_seeds(files, &mask, &anchors, k, &opts, &mut caps);
    let chains = chain_seeds(&mask, &seeds);
    let blocks = verify_chains(files, &chains, &seeds, &opts, &mut caps);
    let blocks = disjoint_blocks(files.len(), blocks);
    let lines = fuzzy_lines(files.len(), &blocks, exact);
    FuzzyDuplication {
        lines,
        blocks,
        warnings: caps.warnings(),
    }
}

/// Exact copy token ranges are masked; exact original ranges stay active as
/// fuzzy references (ADR-0042).
struct Mask {
    blocked: Vec<Vec<bool>>,
    prefix: Vec<Vec<usize>>,
}

impl Mask {
    fn new(files: &[&[Token]], exact: &Duplication) -> Self {
        let mut blocked: Vec<Vec<bool>> = files.iter().map(|t| vec![false; t.len()]).collect();
        for block in &exact.blocks {
            let copy = block.copy;
            let Some(flags) = blocked.get_mut(copy.file) else {
                continue;
            };
            let end = copy.end_token.min(flags.len());
            for flag in &mut flags[copy.start_token.min(end)..end] {
                *flag = true;
            }
        }
        let prefix = blocked.iter().map(|flags| prefix_counts(flags)).collect();
        Self { blocked, prefix }
    }

    fn blocked(&self, file: usize, index: usize) -> bool {
        self.blocked
            .get(file)
            .and_then(|flags| flags.get(index))
            .copied()
            .unwrap_or(true)
    }

    fn active(&self, file: usize, index: usize) -> bool {
        !self.blocked(file, index)
    }

    fn range_active(&self, file: usize, start: usize, end: usize) -> bool {
        if start > end {
            return false;
        }
        let Some(prefix) = self.prefix.get(file) else {
            return false;
        };
        match (prefix.get(start), prefix.get(end)) {
            (Some(&a), Some(&b)) => a == b,
            _ => false,
        }
    }
}

fn prefix_counts(flags: &[bool]) -> Vec<usize> {
    let mut out = Vec::with_capacity(flags.len() + 1);
    let mut count = 0usize;
    out.push(0);
    for &flag in flags {
        count += usize::from(flag);
        out.push(count);
    }
    out
}

#[derive(Default)]
struct Caps {
    exploration_cap: bool,
    block_cap: bool,
    verification_cap: bool,
}

impl Caps {
    fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.exploration_cap {
            out.push(format!(
                "fuzzy duplication: stopped exploring candidate seeds after {MAX_EXPLORATION_WORK} token comparisons"
            ));
        }
        if self.block_cap {
            out.push(format!(
                "fuzzy duplication: stopped extending a block at {MAX_BLOCK_TOKENS} tokens"
            ));
        }
        if self.verification_cap {
            out.push(format!(
                "fuzzy duplication: stopped verifying after {MAX_VERIFICATION_CELLS} alignment cells"
            ));
        }
        out
    }
}

/// Keep the configured `k=5, w=20` defaults while shrinking them enough for
/// small `min_tokens` values, so a match of exactly `min_tokens` still has a
/// winnowed anchor.
fn winnowing_params(min_tokens: usize) -> (usize, usize) {
    let k = WINNOW_K.min(min_tokens.max(1));
    let w = WINNOW_W.min(min_tokens.saturating_sub(k - 1).max(1));
    (k, w)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Anchor {
    hash: u64,
    file: usize,
    pos: usize,
}

fn collect_anchors(files: &[&[Token]], mask: &Mask, k: usize, w: usize) -> Vec<Anchor> {
    let mut out = Vec::new();
    for (file, tokens) in files.iter().enumerate() {
        out.extend(file_anchors(file, tokens, mask, k, w));
    }
    out.sort_unstable();
    out
}

fn file_anchors(file: usize, tokens: &[Token], mask: &Mask, k: usize, w: usize) -> Vec<Anchor> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some((start, end)) = next_active_run(tokens, mask, file, at) {
        at = end;
        if end - start < k {
            continue;
        }
        let hashes = gram_hashes(tokens, start, end, k);
        out.extend(winnow(&hashes, w).into_iter().map(|pos| Anchor {
            hash: hashes[pos],
            file,
            pos: start + pos,
        }));
    }
    out
}

fn next_active_run(
    tokens: &[Token],
    mask: &Mask,
    file: usize,
    mut at: usize,
) -> Option<(usize, usize)> {
    while at < tokens.len() && mask.blocked(file, at) {
        at += 1;
    }
    if at >= tokens.len() {
        return None;
    }
    let start = at;
    while at < tokens.len() && !mask.blocked(file, at) {
        at += 1;
    }
    Some((start, at))
}

fn gram_hashes(tokens: &[Token], start: usize, end: usize, k: usize) -> Vec<u64> {
    let top = BASE.wrapping_pow(k as u32 - 1);
    let mut hash = 0u64;
    for token in &tokens[start..start + k] {
        hash = hash.wrapping_mul(BASE).wrapping_add(token.normalized_hash);
    }
    let mut out = Vec::with_capacity(end - start - k + 1);
    out.push(hash);
    for i in start + k..end {
        hash = hash
            .wrapping_sub(tokens[i - k].normalized_hash.wrapping_mul(top))
            .wrapping_mul(BASE)
            .wrapping_add(tokens[i].normalized_hash);
        out.push(hash);
    }
    out
}

/// Deterministic winnowing: in every window of `w` k-grams pick the
/// leftmost minimum hash, emitting each distinct chosen position once.
/// A segment shorter than `w` still yields its minimum.
fn winnow(hashes: &[u64], w: usize) -> Vec<usize> {
    if hashes.is_empty() {
        return Vec::new();
    }
    let width = w.clamp(1, hashes.len());
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut out = Vec::new();
    let mut last = None;
    for (i, &hash) in hashes.iter().enumerate() {
        while queue.back().is_some_and(|&back| hashes[back] > hash) {
            queue.pop_back();
        }
        queue.push_back(i);
        let window_start = (i + 1).saturating_sub(width);
        while queue.front().is_some_and(|&front| front < window_start) {
            queue.pop_front();
        }
        if i + 1 < width {
            continue;
        }
        if let Some(&front) = queue.front()
            && last != Some(front)
        {
            out.push(front);
            last = Some(front);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visit {
    Continue,
    Stop,
}

/// Stream candidate pairs from anchor groups in rare-first order, stopping
/// as soon as `visit` returns `Stop`.
fn visit_candidate_pairs(
    anchors: &[Anchor],
    k: usize,
    opts: &FuzzyOptions,
    visit: &mut impl FnMut(Anchor, Anchor) -> Visit,
) -> Visit {
    for (start, end) in anchor_groups(anchors) {
        if visit_group_pairs(&anchors[start..end], k, opts, visit) == Visit::Stop {
            return Visit::Stop;
        }
    }
    Visit::Continue
}

/// Ranges of equal-hash anchors, rare first so exploration budget is spent on
/// distinctive anchors before common ones, with the hash as a stable tie-break.
fn anchor_groups(anchors: &[Anchor]) -> Vec<(usize, usize)> {
    let mut groups = Vec::new();
    let mut i = 0usize;
    while i < anchors.len() {
        let mut j = i + 1;
        while j < anchors.len() && anchors[j].hash == anchors[i].hash {
            j += 1;
        }
        if j - i >= 2 {
            groups.push((i, j));
        }
        i = j;
    }
    groups.sort_unstable_by_key(|&(start, end)| (end - start, anchors[start].hash));
    groups
}

fn visit_group_pairs(
    group: &[Anchor],
    k: usize,
    opts: &FuzzyOptions,
    visit: &mut impl FnMut(Anchor, Anchor) -> Visit,
) -> Visit {
    let sampled;
    let group = if group.len() > MAX_ANCHOR_SAMPLE {
        sampled = sample_group(group);
        sampled.as_slice()
    } else {
        group
    };
    if group.len() <= MAX_ALL_PAIRS_GROUP {
        visit_all_pairs(group, k, opts, visit)
    } else {
        visit_leader_pairs(group, k, opts, visit)
    }
}

/// Deterministic sample of a frequent anchor group: prefer the first
/// occurrence in each distinct file, then fill in sorted order up to
/// `MAX_ANCHOR_SAMPLE`.
fn sample_group(group: &[Anchor]) -> Vec<Anchor> {
    let mut chosen = BTreeSet::new();
    let mut files = BTreeSet::new();
    for (index, anchor) in group.iter().enumerate() {
        if chosen.len() == MAX_ANCHOR_SAMPLE {
            break;
        }
        if files.insert(anchor.file) {
            chosen.insert(index);
        }
    }
    for (index, _) in group.iter().enumerate() {
        if chosen.len() == MAX_ANCHOR_SAMPLE {
            break;
        }
        chosen.insert(index);
    }
    chosen.into_iter().map(|index| group[index]).collect()
}

fn visit_all_pairs(
    group: &[Anchor],
    k: usize,
    opts: &FuzzyOptions,
    visit: &mut impl FnMut(Anchor, Anchor) -> Visit,
) -> Visit {
    for (offset, first) in group.iter().enumerate() {
        if visit_pairs_with_leader(*first, &group[offset + 1..], k, opts, visit) == Visit::Stop {
            return Visit::Stop;
        }
    }
    Visit::Continue
}

fn visit_leader_pairs(
    group: &[Anchor],
    k: usize,
    opts: &FuzzyOptions,
    visit: &mut impl FnMut(Anchor, Anchor) -> Visit,
) -> Visit {
    let Some((first, rest)) = group.split_first() else {
        return Visit::Continue;
    };
    visit_pairs_with_leader(*first, rest, k, opts, visit)
}

fn visit_pairs_with_leader(
    first: Anchor,
    rest: &[Anchor],
    k: usize,
    opts: &FuzzyOptions,
    visit: &mut impl FnMut(Anchor, Anchor) -> Visit,
) -> Visit {
    for &second in rest {
        if !eligible_pair(&first, &second, k, opts) {
            continue;
        }
        if visit(first, second) == Visit::Stop {
            return Visit::Stop;
        }
    }
    Visit::Continue
}

fn eligible_pair(first: &Anchor, second: &Anchor, k: usize, opts: &FuzzyOptions) -> bool {
    let same_file = first.file == second.file;
    !(same_file && (!opts.same_file || second.pos - first.pos < k))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Seed {
    fa: usize,
    fb: usize,
    a0: usize,
    b0: usize,
    len: usize,
}

#[derive(Debug, Clone, Copy)]
struct WorkBudget {
    remaining: u64,
}

impl WorkBudget {
    fn new(limit: u64) -> Self {
        Self { remaining: limit }
    }

    fn charge(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        true
    }
}

enum ExtendOutcome {
    Seed(Seed),
    NoSeed,
    Exhausted,
}

#[derive(Debug, Clone, Copy)]
struct Extent {
    a0: usize,
    b0: usize,
    len: usize,
}

fn explore_seeds(
    files: &[&[Token]],
    mask: &Mask,
    anchors: &[Anchor],
    k: usize,
    opts: &FuzzyOptions,
    caps: &mut Caps,
) -> Vec<Seed> {
    let mut work = WorkBudget::new(MAX_EXPLORATION_WORK);
    explore_seeds_with_budget(files, mask, anchors, k, opts, caps, &mut work)
}

fn explore_seeds_with_budget(
    files: &[&[Token]],
    mask: &Mask,
    anchors: &[Anchor],
    k: usize,
    opts: &FuzzyOptions,
    caps: &mut Caps,
    work: &mut WorkBudget,
) -> Vec<Seed> {
    let mut seeds = Vec::new();
    let mut exhausted = false;
    visit_candidate_pairs(anchors, k, opts, &mut |first, second| match extend_pair(
        files, mask, k, first, second, work, caps,
    ) {
        ExtendOutcome::Seed(seed) => {
            seeds.push(seed);
            Visit::Continue
        }
        ExtendOutcome::NoSeed => Visit::Continue,
        ExtendOutcome::Exhausted => {
            exhausted = true;
            Visit::Stop
        }
    });
    if exhausted {
        caps.exploration_cap = true;
    }
    seeds.sort_unstable();
    seeds.dedup();
    seeds
}

/// Charge one token comparison; `None` means the exploration budget ran out.
fn charged_same_norm(
    work: &mut WorkBudget,
    a: &[Token],
    i: usize,
    b: &[Token],
    j: usize,
) -> Option<bool> {
    work.charge().then(|| same_norm(a, i, b, j))
}

fn anchor_matches(
    work: &mut WorkBudget,
    ta: &[Token],
    tb: &[Token],
    a: usize,
    b: usize,
    k: usize,
) -> Option<bool> {
    for offset in 0..k {
        match charged_same_norm(work, ta, a + offset, tb, b + offset) {
            None => return None,
            Some(false) => return Some(false),
            Some(true) => {}
        }
    }
    Some(true)
}

fn extend_left(
    work: &mut WorkBudget,
    ta: &[Token],
    tb: &[Token],
    mask: &Mask,
    pair: (Anchor, Anchor),
    extent: &mut Extent,
    max_len: usize,
) -> Option<()> {
    let (first, second) = pair;
    while extent.len < max_len
        && extent.a0 > 0
        && extent.b0 > 0
        && mask.active(first.file, extent.a0 - 1)
        && mask.active(second.file, extent.b0 - 1)
    {
        match charged_same_norm(work, ta, extent.a0 - 1, tb, extent.b0 - 1) {
            None => return None,
            Some(false) => break,
            Some(true) => {
                extent.a0 -= 1;
                extent.b0 -= 1;
                extent.len += 1;
            }
        }
    }
    Some(())
}

fn extend_right(
    work: &mut WorkBudget,
    ta: &[Token],
    tb: &[Token],
    mask: &Mask,
    pair: (Anchor, Anchor),
    extent: &mut Extent,
    max_len: usize,
) -> Option<()> {
    let (first, second) = pair;
    while extent.len < max_len
        && mask.active(first.file, extent.a0 + extent.len)
        && mask.active(second.file, extent.b0 + extent.len)
    {
        match charged_same_norm(work, ta, extent.a0 + extent.len, tb, extent.b0 + extent.len) {
            None => return None,
            Some(false) => break,
            Some(true) => extent.len += 1,
        }
    }
    Some(())
}

fn further_match(
    work: &mut WorkBudget,
    ta: &[Token],
    tb: &[Token],
    mask: &Mask,
    pair: (Anchor, Anchor),
    extent: Extent,
) -> Option<bool> {
    let (first, second) = pair;
    let left = if extent.a0 > 0
        && extent.b0 > 0
        && mask.active(first.file, extent.a0 - 1)
        && mask.active(second.file, extent.b0 - 1)
    {
        charged_same_norm(work, ta, extent.a0 - 1, tb, extent.b0 - 1)?
    } else {
        false
    };
    let right = if mask.active(first.file, extent.a0 + extent.len)
        && mask.active(second.file, extent.b0 + extent.len)
    {
        charged_same_norm(work, ta, extent.a0 + extent.len, tb, extent.b0 + extent.len)?
    } else {
        false
    };
    Some(left || right)
}

fn extend_pair(
    files: &[&[Token]],
    mask: &Mask,
    k: usize,
    first: Anchor,
    second: Anchor,
    work: &mut WorkBudget,
    caps: &mut Caps,
) -> ExtendOutcome {
    let Some(ta) = files.get(first.file) else {
        return ExtendOutcome::NoSeed;
    };
    let Some(tb) = files.get(second.file) else {
        return ExtendOutcome::NoSeed;
    };
    if first.pos.saturating_add(k) > ta.len() || second.pos.saturating_add(k) > tb.len() {
        return ExtendOutcome::NoSeed;
    }
    match anchor_matches(work, ta, tb, first.pos, second.pos, k) {
        None => return ExtendOutcome::Exhausted,
        Some(false) => return ExtendOutcome::NoSeed,
        Some(true) => {}
    }
    let same_file = first.file == second.file;
    let delta = if same_file {
        match second.pos.checked_sub(first.pos) {
            Some(delta) => delta,
            None => return ExtendOutcome::NoSeed,
        }
    } else {
        MAX_BLOCK_TOKENS
    };
    if same_file && delta < k {
        return ExtendOutcome::NoSeed;
    }
    let max_len = delta.min(MAX_BLOCK_TOKENS);
    let mut extent = Extent {
        a0: first.pos,
        b0: second.pos,
        len: k,
    };
    if extend_left(work, ta, tb, mask, (first, second), &mut extent, max_len).is_none() {
        return ExtendOutcome::Exhausted;
    }
    if extend_right(work, ta, tb, mask, (first, second), &mut extent, max_len).is_none() {
        return ExtendOutcome::Exhausted;
    }
    if max_len == MAX_BLOCK_TOKENS && extent.len == MAX_BLOCK_TOKENS {
        match further_match(work, ta, tb, mask, (first, second), extent) {
            None => return ExtendOutcome::Exhausted,
            Some(true) => caps.block_cap = true,
            Some(false) => {}
        }
    }
    ExtendOutcome::Seed(Seed {
        fa: first.file,
        fb: second.file,
        a0: extent.a0,
        b0: extent.b0,
        len: extent.len,
    })
}

fn same_norm(a: &[Token], i: usize, b: &[Token], j: usize) -> bool {
    match (a.get(i), b.get(j)) {
        (Some(x), Some(y)) => x.normalized_hash == y.normalized_hash,
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Chain {
    fa: usize,
    fb: usize,
    a_start: usize,
    a_end: usize,
    b_start: usize,
    b_end: usize,
    /// Index range into the sorted seeds that formed this chain, so an
    /// overlong chain can be split at its widest gap during verification.
    seed_start: usize,
    seed_end: usize,
}

impl Chain {
    fn from_seed(seed: Seed, index: usize) -> Self {
        Chain {
            fa: seed.fa,
            fb: seed.fb,
            a_start: seed.a0,
            a_end: seed.a0 + seed.len,
            b_start: seed.b0,
            b_end: seed.b0 + seed.len,
            seed_start: index,
            seed_end: index + 1,
        }
    }
}

fn chain_seeds(mask: &Mask, seeds: &[Seed]) -> Vec<Chain> {
    let mut chains = Vec::new();
    let mut current: Option<Chain> = None;
    for (index, &seed) in seeds.iter().enumerate() {
        let extended = current.and_then(|chain| {
            can_chain(mask, &chain, &seed).then(|| extend_chain(&chain, &seed, index))
        });
        if let Some(chain) = extended {
            current = Some(chain);
            continue;
        }
        if let Some(chain) = current.take() {
            chains.push(chain);
        }
        current = Some(Chain::from_seed(seed, index));
    }
    if let Some(chain) = current {
        chains.push(chain);
    }
    chains
}

fn can_chain(mask: &Mask, chain: &Chain, seed: &Seed) -> bool {
    if chain.fa != seed.fa || chain.fb != seed.fb {
        return false;
    }
    if seed.a0 < chain.a_end || seed.b0 < chain.b_end {
        return false;
    }
    let new_a_end = seed.a0 + seed.len;
    let new_b_end = seed.b0 + seed.len;
    if new_a_end - chain.a_start > MAX_BLOCK_TOKENS || new_b_end - chain.b_start > MAX_BLOCK_TOKENS
    {
        return false;
    }
    if seed.a0 - chain.a_end > MAX_CHAIN_GAP || seed.b0 - chain.b_end > MAX_CHAIN_GAP {
        return false;
    }
    if !mask.range_active(chain.fa, chain.a_end, seed.a0)
        || !mask.range_active(chain.fb, chain.b_end, seed.b0)
    {
        return false;
    }
    chain.fa != chain.fb || new_a_end <= chain.b_start
}

fn extend_chain(chain: &Chain, seed: &Seed, index: usize) -> Chain {
    Chain {
        fa: chain.fa,
        fb: chain.fb,
        a_start: chain.a_start,
        a_end: chain.a_end.max(seed.a0 + seed.len),
        b_start: chain.b_start,
        b_end: chain.b_end.max(seed.b0 + seed.len),
        seed_start: chain.seed_start,
        seed_end: index + 1,
    }
}

fn verify_chains(
    files: &[&[Token]],
    chains: &[Chain],
    seeds: &[Seed],
    opts: &FuzzyOptions,
    caps: &mut Caps,
) -> Vec<FuzzyBlock> {
    let mut budget = MAX_VERIFICATION_CELLS;
    verify_chains_with_budget(files, chains, seeds, opts, &mut budget, caps)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ChainRank {
    max_seed_len: Reverse<usize>,
    sum_seed_len: Reverse<usize>,
    seed_count: Reverse<usize>,
    max_span_len: Reverse<usize>,
    fa: usize,
    fb: usize,
    a_start: usize,
    a_end: usize,
    b_start: usize,
    b_end: usize,
    seed_start: usize,
    seed_end: usize,
    origin_index: usize,
}

/// Evidence-ranked verification order: chains with longer and more seeds
/// verify first, so a limited cell budget favors strong local evidence over
/// arbitrary file order. The key is a total deterministic order; the final
/// block order still comes from `disjoint_blocks`.
fn rank_chains(chains: &[Chain], seeds: &[Seed]) -> Vec<Chain> {
    let mut ranked: Vec<(usize, Chain)> = chains.iter().copied().enumerate().collect();
    ranked.sort_unstable_by_key(|&(origin, chain)| chain_rank(chain, seeds, origin));
    ranked.into_iter().map(|(_, chain)| chain).collect()
}

fn chain_rank(chain: Chain, seeds: &[Seed], origin_index: usize) -> ChainRank {
    let mut max_seed_len = 0usize;
    let mut sum_seed_len = 0usize;
    if let Some(range) = seeds.get(chain.seed_start..chain.seed_end) {
        for seed in range {
            max_seed_len = max_seed_len.max(seed.len);
            sum_seed_len = sum_seed_len.saturating_add(seed.len);
        }
    }
    let max_span_len = chain
        .a_end
        .saturating_sub(chain.a_start)
        .max(chain.b_end.saturating_sub(chain.b_start));
    ChainRank {
        max_seed_len: Reverse(max_seed_len),
        sum_seed_len: Reverse(sum_seed_len),
        seed_count: Reverse(chain.seed_end.saturating_sub(chain.seed_start)),
        max_span_len: Reverse(max_span_len),
        fa: chain.fa,
        fb: chain.fb,
        a_start: chain.a_start,
        a_end: chain.a_end,
        b_start: chain.b_start,
        b_end: chain.b_end,
        seed_start: chain.seed_start,
        seed_end: chain.seed_end,
        origin_index,
    }
}

fn verify_chains_with_budget(
    files: &[&[Token]],
    chains: &[Chain],
    seeds: &[Seed],
    opts: &FuzzyOptions,
    budget: &mut u64,
    caps: &mut Caps,
) -> Vec<FuzzyBlock> {
    let mut blocks = Vec::new();
    for chain in rank_chains(chains, seeds) {
        // A chain too large for the remaining budget is skipped; the budget
        // stays exhausted for the pass, but a later smaller chain can still
        // fit and verify.
        verify_chain_with_splits(files, chain, seeds, opts, budget, caps, &mut blocks);
    }
    blocks
}

/// Verify a chain; if it is rejected for similarity or quality, split it at
/// its widest seed gap and retry the pieces. One far-away seed chained across
/// a large gap must not hide a strong local block. When the chain runs out of
/// verification budget, stop verifying it without consuming any cell budget.
fn verify_chain_with_splits(
    files: &[&[Token]],
    chain: Chain,
    seeds: &[Seed],
    opts: &FuzzyOptions,
    budget: &mut u64,
    caps: &mut Caps,
    blocks: &mut Vec<FuzzyBlock>,
) {
    let mut pending = vec![chain];
    while let Some(chain) = pending.pop() {
        match verify_chain(files, &chain, seeds, opts, budget, caps) {
            ChainCheck::Block(block) => blocks.push(block),
            ChainCheck::Rejected => {}
            ChainCheck::Split => {
                if let Some((left, right)) = split_chain(&chain, seeds) {
                    pending.push(right);
                    pending.push(left);
                }
            }
            ChainCheck::Budget => return,
        }
    }
}

/// Split a chain only at a gap present on both sides: a one-sided gap is
/// an insertion/deletion the alignment should score as an edit, while a
/// two-sided divergent gap can be an unrelated seed chained far from a block.
fn split_chain(chain: &Chain, seeds: &[Seed]) -> Option<(Chain, Chain)> {
    let count = chain.seed_end.checked_sub(chain.seed_start)?;
    if count < 2 {
        return None;
    }
    let split = widest_divergent_gap(chain, seeds)?;
    let left = chain_for_range(seeds, chain.seed_start, split)?;
    let right = chain_for_range(seeds, split, chain.seed_end)?;
    Some((left, right))
}

fn widest_divergent_gap(chain: &Chain, seeds: &[Seed]) -> Option<usize> {
    let mut split = None;
    let mut widest = 0usize;
    for index in chain.seed_start + 1..chain.seed_end {
        let previous = seeds.get(index - 1)?;
        let next = seeds.get(index)?;
        let gap_a = next.a0.saturating_sub(previous.a0 + previous.len);
        let gap_b = next.b0.saturating_sub(previous.b0 + previous.len);
        if gap_a == 0 || gap_b == 0 {
            continue;
        }
        let gap = gap_a.max(gap_b);
        if gap > widest {
            widest = gap;
            split = Some(index);
        }
    }
    split
}

fn chain_for_range(seeds: &[Seed], start: usize, end: usize) -> Option<Chain> {
    let first = seeds.get(start)?;
    let last = seeds.get(end.checked_sub(1)?)?;
    Some(Chain {
        fa: first.fa,
        fb: first.fb,
        a_start: first.a0,
        a_end: last.a0 + last.len,
        b_start: first.b0,
        b_end: last.b0 + last.len,
        seed_start: start,
        seed_end: end,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ChainCheck {
    Block(FuzzyBlock),
    Rejected,
    Split,
    Budget,
}

fn verify_chain(
    files: &[&[Token]],
    chain: &Chain,
    seeds: &[Seed],
    opts: &FuzzyOptions,
    budget: &mut u64,
    caps: &mut Caps,
) -> ChainCheck {
    let Some((ta, tb)) = file_pair(files, chain) else {
        return ChainCheck::Rejected;
    };
    let (Some(a), Some(b)) = (
        ta.get(chain.a_start..chain.a_end),
        tb.get(chain.b_start..chain.b_end),
    ) else {
        return ChainCheck::Rejected;
    };
    let original = span(chain.fa, a, chain.a_start);
    let copy = span(chain.fb, b, chain.b_start);
    let max_len = a.len().max(b.len());
    if max_len == 0
        || a.len().min(b.len()) < opts.min_tokens
        || span_lines(&original) < opts.min_lines
        || span_lines(&copy) < opts.min_lines
    {
        return ChainCheck::Rejected;
    }
    if let Some(check) = pre_lcs_check(chain, seeds, a, b, opts) {
        return check;
    }
    let Some(matched) = verified_matches(a, b, budget, caps) else {
        return ChainCheck::Budget;
    };
    check_block(chain, a, b, matched, opts)
}

fn span_lines(span: &Span) -> usize {
    span.end_line - span.start_line + 1
}

/// Cheap zero-cell rejections that can be decided before computing the LCS.
/// The similarity-ratio and quality checks return `Split` so a local sub-block
/// can still be recovered. They only run when the chain's seeds prove
/// `matched >= min_tokens`; otherwise the LCS must decide between `Rejected`
/// and `Split` exactly as before.
fn pre_lcs_check(
    chain: &Chain,
    seeds: &[Seed],
    a: &[Token],
    b: &[Token],
    opts: &FuzzyOptions,
) -> Option<ChainCheck> {
    if chain_seed_lower_bound(chain, seeds) < opts.min_tokens {
        return None;
    }
    let min_len = a.len().min(b.len()) as u64;
    let max_len = a.len().max(b.len()) as u64;
    if min_len.saturating_mul(10_000) < u64::from(opts.min_similarity_bps).saturating_mul(max_len) {
        return Some(ChainCheck::Split);
    }
    if !passes_quality(a, b, opts) {
        return Some(ChainCheck::Split);
    }
    None
}

/// A valid chain's seeds are disjoint matching runs in increasing order, so
/// their total length is a lower bound on the verified LCS length.
fn chain_seed_lower_bound(chain: &Chain, seeds: &[Seed]) -> usize {
    let Some(range) = seeds.get(chain.seed_start..chain.seed_end) else {
        return 0;
    };
    range
        .iter()
        .filter(|seed| {
            seed.fa == chain.fa
                && seed.fb == chain.fb
                && seed.a0 >= chain.a_start
                && seed.a0.saturating_add(seed.len) <= chain.a_end
                && seed.b0 >= chain.b_start
                && seed.b0.saturating_add(seed.len) <= chain.b_end
        })
        .fold(0usize, |sum, seed| sum.saturating_add(seed.len))
}

fn file_pair<'a>(files: &'a [&'a [Token]], chain: &Chain) -> Option<(&'a [Token], &'a [Token])> {
    Some((*files.get(chain.fa)?, *files.get(chain.fb)?))
}

/// `None` when the verification budget ran out; `Some(matched)` otherwise.
fn verified_matches(a: &[Token], b: &[Token], budget: &mut u64, caps: &mut Caps) -> Option<usize> {
    if same_norm_slice(a, b) {
        return Some(a.len());
    }
    let cells = (a.len() as u64).saturating_mul(b.len() as u64);
    if cells > *budget {
        caps.verification_cap = true;
        return None;
    }
    *budget -= cells;
    Some(lcs_len(a, b))
}

fn check_block(
    chain: &Chain,
    a: &[Token],
    b: &[Token],
    matched: usize,
    opts: &FuzzyOptions,
) -> ChainCheck {
    let max_len = a.len().max(b.len());
    if max_len == 0 {
        return ChainCheck::Rejected;
    }
    let original = span(chain.fa, a, chain.a_start);
    let copy = span(chain.fb, b, chain.b_start);
    if matched < opts.min_tokens
        || span_lines(&original) < opts.min_lines
        || span_lines(&copy) < opts.min_lines
    {
        return ChainCheck::Rejected;
    }
    let similarity_bps = ((matched as u64 * 10_000) / max_len as u64) as u32;
    if similarity_bps < opts.min_similarity_bps {
        return ChainCheck::Split;
    }
    if !passes_quality(a, b, opts) {
        return ChainCheck::Split;
    }
    ChainCheck::Block(FuzzyBlock {
        original,
        copy,
        similarity_bps,
    })
}

/// Distinct normalized tokens and unique normalized n-grams reject repetitive
/// boilerplate (fixtures, declaration runs, accessor templates) while keeping
/// renamed/literal-changed copies, whose normalized sequences are unchanged.
fn passes_quality(a: &[Token], b: &[Token], opts: &FuzzyOptions) -> bool {
    let span_ok = |tokens: &[Token]| {
        (opts.min_distinct_tokens == 0 || distinct_normalized(tokens) >= opts.min_distinct_tokens)
            && (opts.min_unique_gram_bps == 0
                || unique_gram_bps(tokens) >= opts.min_unique_gram_bps)
    };
    span_ok(a) && span_ok(b)
}

fn distinct_normalized(tokens: &[Token]) -> usize {
    tokens
        .iter()
        .map(|token| token.normalized_hash)
        .collect::<BTreeSet<_>>()
        .len()
}

fn unique_gram_bps(tokens: &[Token]) -> u32 {
    if tokens.is_empty() {
        return 0;
    }
    let k = UNIQUE_GRAM_LEN.min(tokens.len());
    let mut grams = gram_hashes(tokens, 0, tokens.len(), k);
    let total = grams.len() as u64;
    grams.sort_unstable();
    grams.dedup();
    ((grams.len() as u64 * 10_000) / total) as u32
}

fn span(file: usize, tokens: &[Token], start: usize) -> Span {
    let start_line = tokens.first().map_or(1, |t| t.line);
    let end_line = tokens.last().map_or(start_line, |t| t.line);
    Span {
        file,
        start_line,
        end_line,
        start_token: start,
        end_token: start + tokens.len(),
    }
}

fn same_norm_slice(a: &[Token], b: &[Token]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.normalized_hash == y.normalized_hash)
}

fn lcs_len(a: &[Token], b: &[Token]) -> usize {
    let mut previous = vec![0u32; b.len() + 1];
    let mut current = vec![0u32; b.len() + 1];
    for x in a {
        current[0] = 0;
        for (j, y) in b.iter().enumerate() {
            current[j + 1] = if x.normalized_hash == y.normalized_hash {
                previous[j] + 1
            } else {
                current[j].max(previous[j + 1])
            };
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous.last().copied().unwrap_or(0) as usize
}

fn disjoint_blocks(files: usize, mut blocks: Vec<FuzzyBlock>) -> Vec<FuzzyBlock> {
    blocks.sort_by_key(block_key);
    let mut accepted = Vec::new();
    let mut covered = vec![0usize; files];
    for block in blocks {
        let Some(until) = covered.get_mut(block.copy.file) else {
            continue;
        };
        if block.copy.start_token < *until {
            continue;
        }
        *until = block.copy.end_token;
        accepted.push(block);
    }
    accepted
}

fn block_key(
    block: &FuzzyBlock,
) -> (
    usize,
    usize,
    Reverse<u32>,
    Reverse<usize>,
    usize,
    usize,
    usize,
) {
    let copy_len = block.copy.end_token.saturating_sub(block.copy.start_token);
    (
        block.copy.file,
        block.copy.start_token,
        Reverse(block.similarity_bps),
        Reverse(copy_len),
        block.original.file,
        block.original.start_token,
        block.original.end_token,
    )
}

fn fuzzy_lines(files: usize, blocks: &[FuzzyBlock], exact: &Duplication) -> Vec<BTreeSet<usize>> {
    let mut lines = vec![BTreeSet::new(); files];
    for block in blocks {
        for s in [block.original, block.copy] {
            if let Some(set) = lines.get_mut(s.file) {
                set.extend(s.start_line..=s.end_line);
            }
        }
    }
    for (set, exact_lines) in lines.iter_mut().zip(&exact.lines) {
        set.retain(|line| !exact_lines.contains(line));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::duplication::detect as detect_exact;
    use proptest::prelude::*;

    /// Tokens with distinct exact and normalized hashes, `per_line` per line.
    fn stream(norm: u64, exact: u64, len: usize, per_line: usize) -> Vec<Token> {
        (0..len)
            .map(|i| Token {
                hash: exact.wrapping_add(i as u64),
                normalized_hash: norm.wrapping_add(i as u64),
                line: 1 + i / per_line,
            })
            .collect()
    }

    fn no_exact(files: usize) -> Duplication {
        Duplication {
            lines: vec![BTreeSet::new(); files],
            blocks: Vec::new(),
        }
    }

    fn opts(min_tokens: usize, min_lines: usize, min_similarity_bps: u32) -> FuzzyOptions {
        FuzzyOptions {
            min_tokens,
            min_lines,
            min_similarity_bps,
            same_file: false,
            min_distinct_tokens: 10,
            min_unique_gram_bps: 3000,
        }
    }

    #[test]
    fn detects_normalized_copy_with_different_identifiers_and_literals() {
        let a = stream(100, 1000, 40, 4);
        let b = stream(100, 5000, 40, 4);
        let out = detect_fuzzy(&[&a, &b], &no_exact(2), opts(20, 3, 8000));
        assert_eq!(out.blocks.len(), 1);
        let block = out.blocks[0];
        assert_eq!((block.original.file, block.original.start_line), (0, 1));
        assert_eq!((block.copy.file, block.copy.start_line), (1, 1));
        assert_eq!(block.similarity_bps, 10_000);
        assert!(out.lines[0].contains(&1) && out.lines[1].contains(&10));
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    #[test]
    fn enforces_min_tokens_min_lines_and_min_similarity() {
        let a = stream(0, 0, 20, 4);
        let b = stream(0, 100, 20, 4);
        let exact = no_exact(2);
        assert_eq!(
            detect_fuzzy(&[&a, &b], &exact, opts(20, 5, 8000))
                .blocks
                .len(),
            1
        );
        assert!(
            detect_fuzzy(&[&a, &b], &exact, opts(21, 5, 8000))
                .blocks
                .is_empty()
        );
        assert!(
            detect_fuzzy(&[&a, &b], &exact, opts(20, 6, 8000))
                .blocks
                .is_empty()
        );
        assert!(
            detect_fuzzy(&[&a, &b], &exact, opts(20, 5, 10_001))
                .blocks
                .is_empty()
        );
    }

    #[test]
    fn enforces_min_lines_on_original_and_copy_spans() {
        let exact = no_exact(2);
        // Original has 4 lines, copy has 10: both must reach min_lines.
        let short_original = stream(0, 0, 20, 5);
        let long_copy = stream(0, 100, 20, 2);
        assert!(
            detect_fuzzy(&[&short_original, &long_copy], &exact, opts(20, 5, 8000))
                .blocks
                .is_empty()
        );
        assert_eq!(
            detect_fuzzy(&[&short_original, &long_copy], &exact, opts(20, 4, 8000))
                .blocks
                .len(),
            1
        );
        // Reverse: original has 10 lines, copy has 4.
        let long_original = stream(0, 0, 20, 2);
        let short_copy = stream(0, 100, 20, 5);
        assert!(
            detect_fuzzy(&[&long_original, &short_copy], &exact, opts(20, 5, 8000))
                .blocks
                .is_empty()
        );
        assert_eq!(
            detect_fuzzy(&[&long_original, &short_copy], &exact, opts(20, 4, 8000))
                .blocks
                .len(),
            1
        );
    }

    #[test]
    fn disjoint_blocks_prefers_similarity_then_longer_copy() {
        let span = |file, start_line, end_line, start_token, end_token| Span {
            file,
            start_line,
            end_line,
            start_token,
            end_token,
        };
        let block = |original, copy, similarity_bps| FuzzyBlock {
            original,
            copy,
            similarity_bps,
        };
        // Same copy start and score: the longer copy span wins.
        let shorter = block(span(0, 1, 10, 0, 10), span(1, 1, 10, 0, 10), 9_000);
        let longer = block(span(0, 1, 20, 0, 20), span(1, 1, 20, 0, 20), 9_000);
        let out = disjoint_blocks(2, vec![shorter, longer]);
        assert_eq!(out, vec![longer]);

        // Same copy start: higher similarity wins before a longer copy span.
        let similar_short = block(span(0, 1, 5, 0, 5), span(1, 1, 5, 0, 5), 9_500);
        let less_similar_long = block(span(0, 1, 20, 0, 20), span(1, 1, 20, 0, 20), 9_000);
        let out = disjoint_blocks(2, vec![less_similar_long, similar_short]);
        assert_eq!(out, vec![similar_short]);

        // Full ties use the original span as a deterministic tie-break.
        let earlier_original = block(span(0, 1, 5, 0, 5), span(1, 1, 5, 10, 15), 9_000);
        let later_original = block(span(2, 1, 5, 0, 5), span(1, 1, 5, 10, 15), 9_000);
        let out = disjoint_blocks(3, vec![later_original, earlier_original]);
        assert_eq!(out, vec![earlier_original]);
    }

    #[test]
    fn budget_exhausted_chain_skips_only_itself() {
        let pair = |base: u64, len: usize| -> (Vec<Token>, Vec<Token>) {
            let make = |last_norm: u64, exact_base: u64| -> Vec<Token> {
                (0..len)
                    .map(|i| Token {
                        hash: exact_base + i as u64,
                        normalized_hash: if i + 1 == len {
                            last_norm
                        } else {
                            base + i as u64
                        },
                        line: 1 + i / 4,
                    })
                    .collect()
            };
            (make(base + len as u64 - 1, 0), make(9_999, 10_000))
        };
        let (big_original, big_copy) = pair(0, 20);
        let (small_original, small_copy) = pair(1_000, 5);
        let files = [
            big_original.as_slice(),
            big_copy.as_slice(),
            small_original.as_slice(),
            small_copy.as_slice(),
        ];
        let chain = |fa, fb, len| Chain {
            fa,
            fb,
            a_start: 0,
            a_end: len,
            b_start: 0,
            b_end: len,
            seed_start: 0,
            seed_end: 1,
        };
        let chains = vec![chain(0, 1, 20), chain(2, 3, 5)];
        let mut caps = Caps::default();
        let mut budget = 100u64;
        let loose = FuzzyOptions {
            min_distinct_tokens: 0,
            min_unique_gram_bps: 0,
            ..opts(1, 1, 0)
        };
        let blocks =
            verify_chains_with_budget(&files, &chains, &[], &loose, &mut budget, &mut caps);
        assert_eq!(blocks.len(), 1, "the smaller chain still verifies");
        assert_eq!(blocks[0].copy.file, 3);
        assert!(caps.verification_cap, "the skipped chain warns");
        assert_eq!(budget, 75, "only verified alignment cells are charged");
    }

    #[test]
    fn verification_ranks_chains_by_seed_evidence() {
        let chain = |a_start, a_end, b_start, b_end, seed_start, seed_end| Chain {
            fa: 0,
            fb: 1,
            a_start,
            a_end,
            b_start,
            b_end,
            seed_start,
            seed_end,
        };
        let seed = |a0, b0, len| Seed {
            fa: 0,
            fb: 1,
            a0,
            b0,
            len,
        };
        let seeds = [seed(0, 0, 5), seed(100, 100, 20), seed(200, 200, 20)];
        let low = chain(0, 5, 0, 5, 0, 1);
        let high = chain(0, 120, 0, 120, 0, 2);
        let ranked = rank_chains(&[low, high], &seeds);
        assert_eq!(ranked, vec![high, low], "longer max seed verifies first");

        let short_sum = chain(0, 40, 0, 40, 1, 2);
        let long_sum = chain(0, 40, 0, 40, 1, 3);
        let ranked = rank_chains(&[short_sum, long_sum], &seeds);
        assert_eq!(
            ranked,
            vec![long_sum, short_sum],
            "equal max seed breaks ties by total seed length"
        );

        let lower_fa = chain(0, 40, 0, 40, 1, 3);
        let higher_fa = Chain {
            fa: 0,
            fb: 2,
            ..lower_fa
        };
        let ranked = rank_chains(&[higher_fa, lower_fa], &seeds);
        assert_eq!(ranked, vec![lower_fa, higher_fa], "file ids break ties");
        assert_eq!(
            rank_chains(&[lower_fa, higher_fa], &seeds),
            ranked,
            "ranking does not depend on input order"
        );
    }

    #[test]
    fn pre_lcs_checks_reject_and_split_without_cells() {
        let chain = |a_end, b_end| Chain {
            fa: 0,
            fb: 1,
            a_start: 0,
            a_end,
            b_start: 0,
            b_end,
            seed_start: 0,
            seed_end: 1,
        };
        let seed = Seed {
            fa: 0,
            fb: 1,
            a0: 0,
            b0: 0,
            len: 5,
        };
        let seeds = [seed];

        // Both-span min_tokens and min_lines rejections are zero-cell.
        let a = stream(0, 0, 20, 10);
        let b = stream(0, 100, 20, 10);
        let files = [a.as_slice(), b.as_slice()];
        let mut budget = 100u64;
        let mut caps = Caps::default();
        let too_short = opts(21, 1, 8000);
        assert_eq!(
            verify_chain(
                &files,
                &chain(20, 20),
                &seeds,
                &too_short,
                &mut budget,
                &mut caps
            ),
            ChainCheck::Rejected
        );
        let too_few_lines = opts(5, 3, 8000);
        assert_eq!(
            verify_chain(
                &files,
                &chain(20, 20),
                &seeds,
                &too_few_lines,
                &mut budget,
                &mut caps
            ),
            ChainCheck::Rejected
        );
        assert_eq!(budget, 100, "line and token rejections consume no cells");

        // Exact ratio boundary: 8/10 * 10000 == 8000 passes and scores 8000.
        let mut a10 = stream(0, 0, 10, 2);
        let mut b8 = stream(0, 100, 8, 2);
        a10.truncate(10);
        b8.truncate(8);
        let files = [a10.as_slice(), b8.as_slice()];
        let mut budget = 100u64;
        let mut caps = Caps::default();
        let loose = FuzzyOptions {
            min_distinct_tokens: 0,
            min_unique_gram_bps: 0,
            ..opts(5, 1, 8000)
        };
        assert_eq!(
            verify_chain(
                &files,
                &chain(10, 8),
                &seeds,
                &loose,
                &mut budget,
                &mut caps
            ),
            ChainCheck::Block(FuzzyBlock {
                original: span(0, &a10, 0),
                copy: span(1, &b8, 0),
                similarity_bps: 8000
            })
        );
        assert_eq!(budget, 20, "the LCS still charges its cells when needed");

        // Just below the ratio boundary returns Split with zero cells.
        let b7 = stream(0, 100, 7, 2);
        let files = [a10.as_slice(), b7.as_slice()];
        let mut budget = 100u64;
        assert_eq!(
            verify_chain(
                &files,
                &chain(10, 7),
                &seeds,
                &loose,
                &mut budget,
                &mut caps
            ),
            ChainCheck::Split
        );
        assert_eq!(budget, 100, "ratio rejection consumes no cells");

        // Quality failures return Split with zero cells.
        let repeated = |offset: u64| -> Vec<Token> {
            (0..100usize)
                .map(|i| Token {
                    hash: offset + i as u64,
                    normalized_hash: (i % 5) as u64,
                    line: 1 + i / 10,
                })
                .collect()
        };
        let (a, b) = (repeated(0), repeated(1_000));
        let files = [a.as_slice(), b.as_slice()];
        let mut budget = 100u64;
        let quality = opts(5, 1, 0);
        assert_eq!(
            verify_chain(
                &files,
                &chain(100, 100),
                &seeds,
                &quality,
                &mut budget,
                &mut caps
            ),
            ChainCheck::Split
        );
        assert_eq!(budget, 100, "quality rejection consumes no cells");

        // Exact equal spans keep the zero-cell fast path.
        let same = stream(42, 0, 20, 4);
        let copy = stream(42, 100, 20, 4);
        let files = [same.as_slice(), copy.as_slice()];
        let mut budget = 100u64;
        assert!(matches!(
            verify_chain(
                &files,
                &chain(20, 20),
                &seeds,
                &opts(20, 3, 8000),
                &mut budget,
                &mut caps
            ),
            ChainCheck::Block(_)
        ));
        assert_eq!(budget, 100, "exact equal spans consume no cells");
    }

    #[test]
    fn ratio_precheck_split_recovers_local_blocks() {
        let tokens = |norms: &[u64]| -> Vec<Token> {
            norms
                .iter()
                .enumerate()
                .map(|(i, &norm)| Token {
                    hash: norm,
                    normalized_hash: norm,
                    line: 1 + i / 10,
                })
                .collect()
        };
        let left: Vec<u64> = (100..120).collect();
        let right: Vec<u64> = (200..220).collect();
        let gap_a: Vec<u64> = (300..500).collect();
        let gap_b: Vec<u64> = vec![700, 701, 702, 703, 704];
        let mut a_norms = left.clone();
        a_norms.extend(&gap_a);
        a_norms.extend(&right);
        let mut b_norms = left.clone();
        b_norms.extend(&gap_b);
        b_norms.extend(&right);
        let (a, b) = (tokens(&a_norms), tokens(&b_norms));
        let files = [a.as_slice(), b.as_slice()];
        let seeds = [
            Seed {
                fa: 0,
                fb: 1,
                a0: 0,
                b0: 0,
                len: 20,
            },
            Seed {
                fa: 0,
                fb: 1,
                a0: 220,
                b0: 25,
                len: 20,
            },
        ];
        let chain = Chain {
            fa: 0,
            fb: 1,
            a_start: 0,
            a_end: 240,
            b_start: 0,
            b_end: 45,
            seed_start: 0,
            seed_end: 2,
        };
        let opts = opts(20, 2, 8000);
        let mut budget = 1_000u64;
        let mut caps = Caps::default();
        let blocks =
            verify_chains_with_budget(&files, &[chain], &seeds, &opts, &mut budget, &mut caps);
        assert_eq!(blocks.len(), 2, "{blocks:?}");
        assert_eq!(
            budget, 1_000,
            "precheck split and exact blocks use no cells"
        );
        assert!(!caps.verification_cap);
    }

    #[test]
    fn edited_clone_scores_from_verified_lcs_alignment() {
        let original = stream(0, 0, 40, 1);
        let mut copy = stream(0, 100, 20, 1);
        copy.extend(stream(900, 1900, 5, 1).into_iter().map(|mut t| {
            t.line += 20;
            t
        }));
        copy.extend(stream(20, 120, 20, 1).into_iter().map(|mut t| {
            t.line += 25;
            t
        }));
        let out = detect_fuzzy(&[&original, &copy], &no_exact(2), opts(20, 3, 8000));
        assert_eq!(out.blocks.len(), 1);
        // 40 matched tokens out of max(40, 45) = 8888 bps.
        assert_eq!(out.blocks[0].similarity_bps, 8_888);
        assert_eq!(out.blocks[0].copy.start_line, 1);
        assert_eq!(out.blocks[0].copy.end_line, 45);
        assert_eq!(
            detect_fuzzy(&[&original, &copy], &no_exact(2), opts(20, 3, 8_888))
                .blocks
                .len(),
            1
        );
        assert!(
            detect_fuzzy(&[&original, &copy], &no_exact(2), opts(20, 3, 8_889))
                .blocks
                .is_empty()
        );
    }

    #[test]
    fn fuzzy_detection_stays_fast_on_large_near_duplicates() {
        let files: Vec<Vec<Token>> = (0u64..8)
            .map(|f| stream(0, f * 100_000, 1_500, 20))
            .collect();
        let refs: Vec<&[Token]> = files.iter().map(Vec::as_slice).collect();
        let started = std::time::Instant::now();
        let out = detect_fuzzy(&refs, &no_exact(files.len()), opts(100, 10, 8000));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(!out.blocks.is_empty());
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    #[test]
    fn masks_exact_copy_spans_but_keeps_originals_as_references() {
        let a = stream(0, 0, 40, 4);
        let b = stream(0, 0, 40, 4);
        let c = stream(0, 5000, 40, 4);
        let exact = detect_exact(&[&a, &b, &c], 20, 3);
        assert_eq!(exact.blocks.len(), 1);
        let out = detect_fuzzy(&[&a, &b, &c], &exact, opts(20, 3, 8000));
        assert_eq!(out.blocks.len(), 1);
        let block = out.blocks[0];
        assert_eq!(block.original.file, 0, "original stays a fuzzy reference");
        assert_eq!(block.copy.file, 2, "masked exact copy is not reused");
        assert_eq!(block.similarity_bps, 10_000);
        assert!(
            out.lines[0].is_empty(),
            "exact-covered original lines subtracted"
        );
        assert!(out.lines[1].is_empty(), "exact copy lines subtracted");
        assert_eq!(out.lines[2], BTreeSet::from_iter(1..=10));
    }

    #[test]
    fn same_file_copy_stays_non_overlapping() {
        let mut file = stream(0, 0, 30, 1);
        file.extend(stream(500, 500, 4, 1).into_iter().map(|mut t| {
            t.line += 30;
            t
        }));
        file.extend(stream(0, 100, 30, 1).into_iter().map(|mut t| {
            t.line += 34;
            t
        }));
        let exact = no_exact(1);
        assert!(
            detect_fuzzy(&[&file], &exact, opts(20, 3, 8000))
                .blocks
                .is_empty(),
            "same-file matches are off by default"
        );
        let same_file = FuzzyOptions {
            same_file: true,
            ..opts(20, 3, 8000)
        };
        let out = detect_fuzzy(&[&file], &exact, same_file);
        assert_eq!(out.blocks.len(), 1);
        let block = out.blocks[0];
        assert!(block.original.end_token <= block.copy.start_token);
        assert_eq!(block.similarity_bps, 10_000);
    }

    #[test]
    fn repetitive_input_is_bounded_without_a_sampling_warning() {
        let n = 200_000;
        let same: Vec<Token> = (0..n)
            .map(|i| Token {
                hash: 7,
                normalized_hash: 7,
                line: i + 1,
            })
            .collect();
        let started = std::time::Instant::now();
        let out = detect_fuzzy(&[&same], &no_exact(1), opts(100, 10, 8000));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(out.blocks.is_empty());
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    #[test]
    fn block_size_cap_warns() {
        let a = stream(0, 0, 2_500, 20);
        let b = stream(0, 50_000, 2_500, 20);
        let out = detect_fuzzy(&[&a, &b], &no_exact(2), opts(100, 10, 8000));
        assert!(
            out.warnings.iter().any(|w| w.contains("2000 tokens")),
            "{:?}",
            out.warnings
        );
    }

    #[test]
    fn exploration_work_cap_warns() {
        let files: Vec<Vec<Token>> = (0u64..64)
            .map(|f| stream(0, f * 100_000, 2_000, 10))
            .collect();
        let refs: Vec<&[Token]> = files.iter().map(Vec::as_slice).collect();
        let started = std::time::Instant::now();
        let out = detect_fuzzy(&refs, &no_exact(files.len()), opts(100, 5, 8000));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(
            out.warnings.iter().any(|w| {
                w.contains("token comparisons") && w.contains(&MAX_EXPLORATION_WORK.to_string())
            }),
            "{:?}",
            out.warnings
        );
    }

    #[test]
    fn exploration_budget_exhaustion_discards_the_partial_seed() {
        let a = stream(0, 0, 10, 2);
        let b = stream(0, 100, 10, 2);
        let files = [a.as_slice(), b.as_slice()];
        let anchors = vec![
            Anchor {
                hash: 1,
                file: 0,
                pos: 0,
            },
            Anchor {
                hash: 1,
                file: 1,
                pos: 0,
            },
        ];
        let mask = Mask::new(&files, &no_exact(2));
        let opts = opts(5, 1, 8000);
        for budget in [1, 9] {
            let mut work = WorkBudget::new(budget);
            let mut caps = Caps::default();
            let seeds =
                explore_seeds_with_budget(&files, &mask, &anchors, 5, &opts, &mut caps, &mut work);
            assert!(
                seeds.is_empty(),
                "budget {budget} must not emit a partial seed"
            );
            assert!(caps.exploration_cap, "budget {budget} must warn");
        }
        let mut work = WorkBudget::new(10);
        let mut caps = Caps::default();
        let seeds =
            explore_seeds_with_budget(&files, &mask, &anchors, 5, &opts, &mut caps, &mut work);
        assert_eq!(
            seeds,
            vec![Seed {
                fa: 0,
                fb: 1,
                a0: 0,
                b0: 0,
                len: 10
            }]
        );
        assert!(!caps.exploration_cap);
        assert_eq!(work.remaining, 0);
    }

    #[test]
    fn frequent_anchor_groups_are_sampled_deterministically_without_warning() {
        let files: Vec<Vec<Token>> = (0u64..70)
            .map(|f| stream(0, f * 100_000, 120, 10))
            .collect();
        let refs: Vec<&[Token]> = files.iter().map(Vec::as_slice).collect();
        let exact = no_exact(files.len());
        let out = detect_fuzzy(&refs, &exact, opts(60, 4, 8000));
        let again = detect_fuzzy(&refs, &exact, opts(60, 4, 8000));
        assert_eq!(out.blocks, again.blocks);
        assert_eq!(out.warnings, again.warnings);
        assert!(!out.blocks.is_empty());
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    fn collect_pairs(
        anchors: &[Anchor],
        opts: &FuzzyOptions,
        limit: usize,
    ) -> Vec<(usize, usize, usize, usize)> {
        let mut pairs = Vec::new();
        visit_candidate_pairs(anchors, 5, opts, &mut |first, second| {
            pairs.push((first.file, first.pos, second.file, second.pos));
            if pairs.len() == limit {
                Visit::Stop
            } else {
                Visit::Continue
            }
        });
        pairs
    }

    #[test]
    fn candidate_groups_are_rare_first_and_bounded_per_group() {
        let mut anchors = Vec::new();
        for hash in 0..160u64 {
            for file in 0..64usize {
                anchors.push(Anchor {
                    hash,
                    file,
                    pos: 10,
                });
            }
        }
        anchors.push(Anchor {
            hash: 1_000,
            file: 0,
            pos: 5,
        });
        anchors.push(Anchor {
            hash: 1_000,
            file: 1,
            pos: 7,
        });
        let pairs = collect_pairs(&anchors, &opts(100, 10, 8000), 1);
        assert_eq!(
            pairs,
            vec![(0, 5, 1, 7)],
            "the rare high-hash group is paired before common low-hash groups"
        );

        let mut group = Vec::new();
        for file in 0..64usize {
            group.push(Anchor {
                hash: 3,
                file,
                pos: 0,
            });
        }
        let pairs = collect_pairs(&group, &opts(100, 10, 8000), usize::MAX);
        assert_eq!(pairs.len(), 63, "large groups pair with their leader only");

        let huge: Vec<Anchor> = (0..80usize)
            .map(|file| Anchor {
                hash: 7,
                file,
                pos: 0,
            })
            .collect();
        let pairs = collect_pairs(&huge, &opts(100, 10, 8000), usize::MAX);
        assert_eq!(pairs.len(), 63, "a group is sampled to 64 occurrences");

        let same_file = vec![
            Anchor {
                hash: 9,
                file: 0,
                pos: 0,
            },
            Anchor {
                hash: 9,
                file: 0,
                pos: 10,
            },
        ];
        assert!(
            collect_pairs(&same_file, &opts(100, 10, 8000), usize::MAX).is_empty(),
            "same-file pairs are skipped by default"
        );
        let with_same_file = FuzzyOptions {
            same_file: true,
            ..opts(100, 10, 8000)
        };
        assert_eq!(
            collect_pairs(&same_file, &with_same_file, usize::MAX).len(),
            1
        );
    }

    #[test]
    fn quality_filter_rejects_repetitive_boilerplate() {
        // Low distinct vocabulary: five hashes repeating.
        let repeated = |offset: u64| -> Vec<Token> {
            (0..100usize)
                .map(|i| Token {
                    hash: offset + i as u64,
                    normalized_hash: (i % 5) as u64,
                    line: 1 + i / 10,
                })
                .collect()
        };
        let (a, b) = (repeated(0), repeated(1_000));
        let exact = no_exact(2);
        let out = detect_fuzzy(&[&a, &b], &exact, opts(50, 5, 8000));
        assert!(out.blocks.is_empty(), "{:?}", out.blocks);

        // Ten distinct hashes, but only one repeated 5-gram pattern.
        let cyclic = |offset: u64| -> Vec<Token> {
            (0..100usize)
                .map(|i| Token {
                    hash: offset + i as u64,
                    normalized_hash: (i % 10) as u64,
                    line: 1 + i / 10,
                })
                .collect()
        };
        let (a, b) = (cyclic(0), cyclic(1_000));
        let distinct_only = FuzzyOptions {
            min_unique_gram_bps: 0,
            ..opts(50, 5, 8000)
        };
        assert!(
            !detect_fuzzy(&[&a, &b], &exact, distinct_only)
                .blocks
                .is_empty()
        );
        assert!(
            detect_fuzzy(&[&a, &b], &exact, opts(50, 5, 8000))
                .blocks
                .is_empty()
        );
    }

    #[test]
    fn chain_gap_does_not_hide_a_local_block() {
        // Mirrors the frag-falcon fg_remove/fg_root pattern: an exact local
        // block, then a mismatch gap and a distant small shared seed. Merging
        // the seed into one chain used to lower the chain's similarity below
        // the threshold and drop the true local block.
        let make = |gap_base: u64| -> Vec<Token> {
            let mut tokens: Vec<Token> = (0..45usize)
                .map(|i| Token {
                    hash: i as u64 + gap_base * 1_000,
                    normalized_hash: i as u64,
                    line: 1 + i,
                })
                .collect();
            for token in &mut tokens[30..40] {
                token.normalized_hash = gap_base + 1_000 + token.hash % 97;
            }
            tokens
        };
        let a = make(0);
        let b = make(1);
        let out = detect_fuzzy(&[&a, &b], &no_exact(2), opts(20, 10, 8000));
        assert_eq!(out.blocks.len(), 1, "{:?}", out.blocks);
        assert_eq!(out.blocks[0].similarity_bps, 10_000);
    }

    fn reference_verify_chain(
        files: &[&[Token]],
        chain: &Chain,
        opts: &FuzzyOptions,
        budget: &mut u64,
        caps: &mut Caps,
    ) -> ChainCheck {
        let Some((ta, tb)) = file_pair(files, chain) else {
            return ChainCheck::Rejected;
        };
        let (Some(a), Some(b)) = (
            ta.get(chain.a_start..chain.a_end),
            tb.get(chain.b_start..chain.b_end),
        ) else {
            return ChainCheck::Rejected;
        };
        if a.len().min(b.len()) < opts.min_tokens {
            return ChainCheck::Rejected;
        }
        let Some(matched) = verified_matches(a, b, budget, caps) else {
            return ChainCheck::Budget;
        };
        check_block(chain, a, b, matched, opts)
    }

    proptest! {
        #![proptest_config(crate::test_support::proptest_config(128))]

        #[test]
        fn pre_lcs_verification_matches_unoptimized_reference(
            prefix in prop::collection::vec(0u64..6, 0..=20),
            tail_a in prop::collection::vec(0u64..6, 0..=25),
            tail_b in prop::collection::vec(0u64..6, 0..=25),
            per_line_a in 1usize..=4,
            per_line_b in 1usize..=4,
            seed_len in 0usize..=20,
            min_tokens in 0usize..=10,
            min_lines in 1usize..=4,
            min_bps in 0u32..=10_000,
            min_distinct in 0usize..=8,
            min_unique in prop_oneof![Just(0u32), Just(3_000), Just(5_000)],
        ) {
            let build = |tail: &[u64], per_line: usize| -> Vec<Token> {
                prefix
                    .iter()
                    .chain(tail)
                    .enumerate()
                    .map(|(i, &norm)| Token {
                        hash: norm,
                        normalized_hash: norm,
                        line: 1 + i / per_line,
                    })
                    .collect()
            };
            let a = build(&tail_a, per_line_a);
            let b = build(&tail_b, per_line_b);
            let files = [a.as_slice(), b.as_slice()];
            let seed_len = seed_len.min(prefix.len());
            let seeds: Vec<Seed> = if seed_len > 0 {
                vec![Seed {
                    fa: 0,
                    fb: 1,
                    a0: 0,
                    b0: 0,
                    len: seed_len,
                }]
            } else {
                Vec::new()
            };
            let chain = Chain {
                fa: 0,
                fb: 1,
                a_start: 0,
                a_end: a.len(),
                b_start: 0,
                b_end: b.len(),
                seed_start: 0,
                seed_end: seeds.len(),
            };
            let opts = FuzzyOptions {
                min_tokens,
                min_lines,
                min_similarity_bps: min_bps,
                same_file: false,
                min_distinct_tokens: min_distinct,
                min_unique_gram_bps: min_unique,
            };
            let mut reference_budget = 20_000u64;
            let mut actual_budget = 20_000u64;
            let mut reference_caps = Caps::default();
            let mut actual_caps = Caps::default();
            let expected = reference_verify_chain(
                &files,
                &chain,
                &opts,
                &mut reference_budget,
                &mut reference_caps,
            );
            let actual = verify_chain(
                &files,
                &chain,
                &seeds,
                &opts,
                &mut actual_budget,
                &mut actual_caps,
            );
            prop_assert_eq!(&actual, &expected);
            prop_assert!(actual_budget >= reference_budget);
        }

        #[test]
        fn blocks_meet_thresholds_and_are_deterministic(
            files in prop::collection::vec(
                prop::collection::vec((0u64..4, 0usize..3), 0..120),
                1..4,
            ),
            min_tokens in 2usize..20,
            min_lines in 1usize..4,
            min_bps in 0u32..=10_000,
        ) {
            let streams: Vec<Vec<Token>> = files
                .into_iter()
                .map(|raw| {
                    let mut line = 1;
                    raw.into_iter()
                        .map(|(norm, newlines)| {
                            line += newlines / 2;
                            Token {
                                hash: norm,
                                normalized_hash: norm,
                                line,
                            }
                        })
                        .collect()
                })
                .collect();
            let refs: Vec<&[Token]> = streams.iter().map(Vec::as_slice).collect();
            let exact = no_exact(refs.len());
            let loose = FuzzyOptions {
                min_distinct_tokens: 1,
                min_unique_gram_bps: 0,
                ..opts(min_tokens, min_lines, min_bps)
            };
            let out = detect_fuzzy(&refs, &exact, loose);
            let again = detect_fuzzy(&refs, &exact, loose);
            prop_assert_eq!(&out.blocks, &again.blocks);
            prop_assert_eq!(&out.lines, &again.lines);
            prop_assert_eq!(&out.warnings, &again.warnings);
            prop_assert_eq!(out.lines.len(), refs.len());
            for block in &out.blocks {
                prop_assert!(block.similarity_bps <= 10_000);
                prop_assert!(block.similarity_bps >= min_bps);
                prop_assert!(block.original.end_line >= block.original.start_line);
                prop_assert!(block.original.end_line - block.original.start_line + 1 >= min_lines);
                prop_assert!(block.copy.end_line >= block.copy.start_line);
                prop_assert!(block.copy.end_line - block.copy.start_line + 1 >= min_lines);
                prop_assert!(block.original.end_token <= refs[block.original.file].len());
                prop_assert!(block.copy.end_token <= refs[block.copy.file].len());
            }
        }

        #[test]
        fn similarity_percent_round_trips_bps(bps in 0u32..=10_000) {
            let pct = similarity_percent(bps);
            prop_assert_eq!((pct * 100.0).round() as u32, bps);
        }
    }
}
