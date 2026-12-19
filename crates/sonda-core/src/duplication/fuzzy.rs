//! Opt-in deterministic fuzzy near-duplicate detection (ADR-0042).
//!
//! Exact duplicates are found first by `super::detect`; this pass masks their
//! copy token ranges (original spans stay available), winnows normalized
//! k-grams into anchors, extends exact seeds, chains nearby seeds, and
//! verifies each chain with a bounded normalized-token LCS. Every reported
//! score comes from that verified alignment, never from the fingerprints.

use super::{Duplication, Span};
use crate::analysis::Token;
use std::collections::{BTreeSet, VecDeque};

const MAX_ANCHOR_OCCURRENCES: usize = 64;
const MAX_CANDIDATE_PAIRS: usize = 10_000;
const MAX_BLOCK_TOKENS: usize = 2_000;
const MAX_CHAIN_GAP: usize = 256;
const MAX_VERIFICATION_CELLS: u64 = 10_000_000;
const WINNOW_K: usize = 5;
const WINNOW_W: usize = 20;
const BASE: u64 = 0x0000_0100_0000_01b3;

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

pub fn detect_fuzzy(
    files: &[&[Token]],
    exact: &Duplication,
    min_tokens: usize,
    min_lines: usize,
    min_similarity_bps: u32,
) -> FuzzyDuplication {
    let mask = Mask::new(files, exact);
    let (k, w) = winnowing_params(min_tokens);
    let anchors = collect_anchors(files, &mask, k, w);
    let mut caps = Caps::default();
    let pairs = candidate_pairs(&anchors, k, &mut caps);
    let seeds = seeds_from_pairs(files, &mask, k, &pairs, &mut caps);
    let chains = chain_seeds(&mask, &seeds);
    let blocks = verify_chains(
        files,
        &chains,
        min_tokens,
        min_lines,
        min_similarity_bps,
        &mut caps,
    );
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
    frequent_skipped: usize,
    candidate_cap: bool,
    block_cap: bool,
    verification_cap: bool,
}

impl Caps {
    fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.frequent_skipped > 0 {
            out.push(format!(
                "fuzzy duplication: skipped {} frequent anchor hash(es) (more than {} occurrences)",
                self.frequent_skipped, MAX_ANCHOR_OCCURRENCES
            ));
        }
        if self.candidate_cap {
            out.push(format!(
                "fuzzy duplication: stopped after {MAX_CANDIDATE_PAIRS} candidate pairs"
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
struct Candidate {
    fa: usize,
    pa: usize,
    fb: usize,
    pb: usize,
}

fn candidate_pairs(anchors: &[Anchor], k: usize, caps: &mut Caps) -> Vec<Candidate> {
    let mut pairs = Vec::new();
    let mut i = 0usize;
    while i < anchors.len() && !caps.candidate_cap {
        let mut j = i + 1;
        while j < anchors.len() && anchors[j].hash == anchors[i].hash {
            j += 1;
        }
        let group = &anchors[i..j];
        if group.len() > MAX_ANCHOR_OCCURRENCES {
            caps.frequent_skipped += 1;
        } else if group.len() >= 2 {
            add_group_pairs(group, k, &mut pairs, caps);
        }
        i = j;
    }
    pairs
}

fn add_group_pairs(group: &[Anchor], k: usize, pairs: &mut Vec<Candidate>, caps: &mut Caps) {
    for (offset, first) in group.iter().enumerate() {
        for second in &group[offset + 1..] {
            if pairs.len() >= MAX_CANDIDATE_PAIRS {
                caps.candidate_cap = true;
                return;
            }
            let overlaps = first.file == second.file && second.pos - first.pos < k;
            if overlaps {
                continue;
            }
            pairs.push(Candidate {
                fa: first.file,
                pa: first.pos,
                fb: second.file,
                pb: second.pos,
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Seed {
    fa: usize,
    fb: usize,
    a0: usize,
    b0: usize,
    len: usize,
}

fn seeds_from_pairs(
    files: &[&[Token]],
    mask: &Mask,
    k: usize,
    pairs: &[Candidate],
    caps: &mut Caps,
) -> Vec<Seed> {
    let mut seeds = Vec::with_capacity(pairs.len());
    for &pair in pairs {
        if let Some(seed) = extend_pair(files, mask, k, pair, caps) {
            seeds.push(seed);
        }
    }
    seeds.sort_unstable();
    seeds.dedup();
    seeds
}

fn extend_pair(
    files: &[&[Token]],
    mask: &Mask,
    k: usize,
    pair: Candidate,
    caps: &mut Caps,
) -> Option<Seed> {
    let ta = files.get(pair.fa)?;
    let tb = files.get(pair.fb)?;
    if pair.pa.saturating_add(k) > ta.len() || pair.pb.saturating_add(k) > tb.len() {
        return None;
    }
    for offset in 0..k {
        if !same_norm(ta, pair.pa + offset, tb, pair.pb + offset) {
            return None;
        }
    }
    let same_file = pair.fa == pair.fb;
    let delta = if same_file {
        pair.pb.checked_sub(pair.pa)?
    } else {
        MAX_BLOCK_TOKENS
    };
    if same_file && delta < k {
        return None;
    }
    let max_len = delta.min(MAX_BLOCK_TOKENS);
    let (mut a0, mut b0, mut len) = (pair.pa, pair.pb, k);
    while len < max_len
        && a0 > 0
        && b0 > 0
        && mask.active(pair.fa, a0 - 1)
        && mask.active(pair.fb, b0 - 1)
        && same_norm(ta, a0 - 1, tb, b0 - 1)
    {
        a0 -= 1;
        b0 -= 1;
        len += 1;
    }
    while len < max_len
        && mask.active(pair.fa, a0 + len)
        && mask.active(pair.fb, b0 + len)
        && same_norm(ta, a0 + len, tb, b0 + len)
    {
        len += 1;
    }
    if max_len == MAX_BLOCK_TOKENS
        && len == MAX_BLOCK_TOKENS
        && further_match(ta, tb, mask, &pair, a0, b0, len)
    {
        caps.block_cap = true;
    }
    Some(Seed {
        fa: pair.fa,
        fb: pair.fb,
        a0,
        b0,
        len,
    })
}

fn further_match(
    ta: &[Token],
    tb: &[Token],
    mask: &Mask,
    pair: &Candidate,
    a0: usize,
    b0: usize,
    len: usize,
) -> bool {
    let left = a0 > 0
        && b0 > 0
        && mask.active(pair.fa, a0 - 1)
        && mask.active(pair.fb, b0 - 1)
        && same_norm(ta, a0 - 1, tb, b0 - 1);
    let right = mask.active(pair.fa, a0 + len)
        && mask.active(pair.fb, b0 + len)
        && same_norm(ta, a0 + len, tb, b0 + len);
    left || right
}

fn same_norm(a: &[Token], i: usize, b: &[Token], j: usize) -> bool {
    match (a.get(i), b.get(j)) {
        (Some(x), Some(y)) => x.normalized_hash == y.normalized_hash,
        _ => false,
    }
}

#[derive(Debug, Clone, Copy)]
struct Chain {
    fa: usize,
    fb: usize,
    a_start: usize,
    a_end: usize,
    b_start: usize,
    b_end: usize,
}

fn chain_seeds(mask: &Mask, seeds: &[Seed]) -> Vec<Chain> {
    let mut chains = Vec::new();
    let mut current: Option<Chain> = None;
    for &seed in seeds {
        let extended = current
            .and_then(|chain| can_chain(mask, &chain, &seed).then(|| extend_chain(&chain, &seed)));
        if let Some(chain) = extended {
            current = Some(chain);
            continue;
        }
        if let Some(chain) = current.take() {
            chains.push(chain);
        }
        current = Some(Chain {
            fa: seed.fa,
            fb: seed.fb,
            a_start: seed.a0,
            a_end: seed.a0 + seed.len,
            b_start: seed.b0,
            b_end: seed.b0 + seed.len,
        });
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

fn extend_chain(chain: &Chain, seed: &Seed) -> Chain {
    Chain {
        fa: chain.fa,
        fb: chain.fb,
        a_start: chain.a_start,
        a_end: chain.a_end.max(seed.a0 + seed.len),
        b_start: chain.b_start,
        b_end: chain.b_end.max(seed.b0 + seed.len),
    }
}

fn verify_chains(
    files: &[&[Token]],
    chains: &[Chain],
    min_tokens: usize,
    min_lines: usize,
    min_similarity_bps: u32,
    caps: &mut Caps,
) -> Vec<FuzzyBlock> {
    let mut blocks = Vec::new();
    let mut budget = MAX_VERIFICATION_CELLS;
    for chain in chains {
        let Some((ta, tb)) = file_pair(files, chain) else {
            continue;
        };
        let (Some(a), Some(b)) = (
            ta.get(chain.a_start..chain.a_end),
            tb.get(chain.b_start..chain.b_end),
        ) else {
            continue;
        };
        let Some(matched) = verified_matches(a, b, &mut budget, caps) else {
            break;
        };
        let Some(block) = make_block(
            chain,
            a,
            b,
            matched,
            min_tokens,
            min_lines,
            min_similarity_bps,
        ) else {
            continue;
        };
        blocks.push(block);
    }
    blocks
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

fn make_block(
    chain: &Chain,
    a: &[Token],
    b: &[Token],
    matched: usize,
    min_tokens: usize,
    min_lines: usize,
    min_similarity_bps: u32,
) -> Option<FuzzyBlock> {
    let max_len = a.len().max(b.len());
    if max_len == 0 {
        return None;
    }
    let similarity_bps = ((matched as u64 * 10_000) / max_len as u64) as u32;
    if similarity_bps < min_similarity_bps || matched < min_tokens {
        return None;
    }
    let original = span(chain.fa, a, chain.a_start);
    let copy = span(chain.fb, b, chain.b_start);
    if copy.end_line - copy.start_line + 1 < min_lines {
        return None;
    }
    Some(FuzzyBlock {
        original,
        copy,
        similarity_bps,
    })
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

fn block_key(block: &FuzzyBlock) -> (usize, usize, usize, usize, usize, usize, u32) {
    (
        block.copy.file,
        block.copy.start_token,
        block.copy.end_token,
        block.original.file,
        block.original.start_token,
        block.original.end_token,
        block.similarity_bps,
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

    #[test]
    fn detects_normalized_copy_with_different_identifiers_and_literals() {
        let a = stream(100, 1000, 40, 4);
        let b = stream(100, 5000, 40, 4);
        let out = detect_fuzzy(&[&a, &b], &no_exact(2), 20, 3, 8000);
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
        assert_eq!(detect_fuzzy(&[&a, &b], &exact, 20, 5, 8000).blocks.len(), 1);
        assert!(
            detect_fuzzy(&[&a, &b], &exact, 21, 5, 8000)
                .blocks
                .is_empty()
        );
        assert!(
            detect_fuzzy(&[&a, &b], &exact, 20, 6, 8000)
                .blocks
                .is_empty()
        );
        assert!(
            detect_fuzzy(&[&a, &b], &exact, 20, 5, 10_001)
                .blocks
                .is_empty()
        );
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
        let out = detect_fuzzy(&[&original, &copy], &no_exact(2), 20, 3, 8000);
        assert_eq!(out.blocks.len(), 1);
        // 40 matched tokens out of max(40, 45) = 8888 bps.
        assert_eq!(out.blocks[0].similarity_bps, 8_888);
        assert_eq!(out.blocks[0].copy.start_line, 1);
        assert_eq!(out.blocks[0].copy.end_line, 45);
        assert_eq!(
            detect_fuzzy(&[&original, &copy], &no_exact(2), 20, 3, 8_888)
                .blocks
                .len(),
            1
        );
        assert!(
            detect_fuzzy(&[&original, &copy], &no_exact(2), 20, 3, 8_889)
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
        let out = detect_fuzzy(&refs, &no_exact(files.len()), 100, 10, 8000);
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
        let out = detect_fuzzy(&[&a, &b, &c], &exact, 20, 3, 8000);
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
        let out = detect_fuzzy(&[&file], &no_exact(1), 20, 3, 8000);
        assert_eq!(out.blocks.len(), 1);
        let block = out.blocks[0];
        assert!(block.original.end_token <= block.copy.start_token);
        assert_eq!(block.similarity_bps, 10_000);
    }

    #[test]
    fn repetitive_input_is_bounded_and_reports_frequency_cap() {
        let n = 200_000;
        let same: Vec<Token> = (0..n)
            .map(|i| Token {
                hash: 7,
                normalized_hash: 7,
                line: i + 1,
            })
            .collect();
        let started = std::time::Instant::now();
        let out = detect_fuzzy(&[&same], &no_exact(1), 100, 10, 8000);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(out.blocks.is_empty());
        assert!(
            out.warnings.iter().any(|w| w.contains("frequent anchor")),
            "{:?}",
            out.warnings
        );
    }

    #[test]
    fn block_size_cap_warns() {
        let a = stream(0, 0, 2_500, 20);
        let b = stream(0, 50_000, 2_500, 20);
        let out = detect_fuzzy(&[&a, &b], &no_exact(2), 100, 10, 8000);
        assert!(
            out.warnings.iter().any(|w| w.contains("2000 tokens")),
            "{:?}",
            out.warnings
        );
    }

    #[test]
    fn candidate_pair_cap_warns() {
        let files: Vec<Vec<Token>> = (0u64..64)
            .map(|f| stream(0, f * 100_000, 200, 10))
            .collect();
        let refs: Vec<&[Token]> = files.iter().map(Vec::as_slice).collect();
        let out = detect_fuzzy(&refs, &no_exact(files.len()), 100, 5, 8000);
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("10000 candidate pairs")),
            "{:?}",
            out.warnings
        );
    }

    proptest! {
        #![proptest_config(crate::test_support::proptest_config(128))]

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
            let out = detect_fuzzy(&refs, &exact, min_tokens, min_lines, min_bps);
            let again = detect_fuzzy(&refs, &exact, min_tokens, min_lines, min_bps);
            prop_assert_eq!(&out.blocks, &again.blocks);
            prop_assert_eq!(&out.lines, &again.lines);
            prop_assert_eq!(&out.warnings, &again.warnings);
            prop_assert_eq!(out.lines.len(), refs.len());
            for block in &out.blocks {
                prop_assert!(block.similarity_bps <= 10_000);
                prop_assert!(block.similarity_bps >= min_bps);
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
