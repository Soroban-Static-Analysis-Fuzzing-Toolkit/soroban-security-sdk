//! Storage detectors (`SSDK002`, `SSDK008`, `SSDK009`, `SSDK023`, `SSDK035`).

use crate::category::Category;
use crate::context::AnalysisContext;
use crate::detector::Detector;
use crate::finding::FindingSink;
use std::collections::BTreeMap;

use crate::model::{StorageAccess, StorageOp, StorageTier};
use crate::rule::{DetectorMeta, Reference, RuleId};
use crate::severity::{Confidence, Severity};

use super::access::judged_flows;

/// `SSDK002`: the same ledger key accessed through more than one storage tier.
///
/// `instance`, `persistent` and `temporary` are distinct key spaces with different
/// lifetimes. Writing a key under one tier and reading it under another silently
/// yields `None`.
#[derive(Debug, Default)]
pub struct StorageTierConfusion;

impl Detector for StorageTierConfusion {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK002"),
        "storage-tier-confusion",
        "The same ledger key is accessed through different storage tiers.",
    )
    .severity(Severity::High)
    .confidence(Confidence::High)
    .category(Category::Storage)
    .description(
        "Soroban's three storage tiers are separate key spaces. A value written to \
         `persistent` is not visible through `instance.get` for the same key, so \
         mixing tiers for one logical key produces missing reads or lost writes.",
    )
    .tags(&["storage", "tiers", "state"])
    .references(&[Reference::new(
        "Stellar docs: Storage",
        "https://developers.stellar.org/docs/learn/encyclopedia/storage/state-archival",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for (key, ops) in keys_by_meaning(ctx.model().storage_ops_by_key()) {
            let mut tiers: Vec<StorageTier> = ops
                .iter()
                .map(|op| op.tier)
                .filter(|tier| *tier != StorageTier::Unknown)
                .collect();
            tiers.sort();
            tiers.dedup();
            if tiers.len() < 2 {
                continue;
            }
            let names: Vec<&str> = tiers.iter().map(|tier| tier.as_str()).collect();
            let primary = ops[0];
            let mut builder = sink
                .report(format!(
                    "ledger key `{key}` is accessed through inconsistent storage tiers ({})",
                    names.join(", ")
                ))
                .primary(primary.site.file, primary.site.span)
                .in_function(primary.site.function.clone());
            for other in ops.iter().skip(1) {
                builder = builder
                    .secondary(other.site.file, other.site.span)
                    .label(format!("{} {}", other.tier, other.access));
            }
            builder
                .note(
                    "Each tier is a different key space, so the value written under one \
                     tier is invisible to a read through another.",
                )
                .help("Pick a single tier for the key and use it everywhere.")
                .emit();
        }
    }
}

crate::declare_detector!(StorageTierConfusion);

/// Regroup storage operations so each group is one logical key.
///
/// A path or constant (`DataKey::Admin`, `COUNTER`) names the same key wherever it
/// appears. A local variable or parameter (`key`, `count_key`) does not: two
/// helpers that each build a `key` are talking about different entries, so such
/// keys are only compared within one function.
fn keys_by_meaning<'m>(
    grouped: BTreeMap<&'m str, Vec<&'m StorageOp>>,
) -> Vec<(String, Vec<&'m StorageOp>)> {
    let mut regrouped: BTreeMap<(String, String), Vec<&StorageOp>> = BTreeMap::new();
    for (key, ops) in grouped {
        let local = key
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        for op in ops {
            let scope = if local {
                op.site.function.clone()
            } else {
                String::new()
            };
            regrouped
                .entry((key.to_string(), scope))
                .or_default()
                .push(op);
        }
    }
    regrouped
        .into_iter()
        .map(|((key, _), ops)| (key, ops))
        .collect()
}

/// `SSDK008`: a write to the `temporary` tier of a key that looks long-lived.
///
/// Temporary entries are deleted permanently when their TTL lapses; unlike
/// persistent entries they cannot be restored.
#[derive(Debug, Default)]
pub struct TemporaryStorageWrite;

impl Detector for TemporaryStorageWrite {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK008"),
        "temporary-storage-for-durable-data",
        "A long-lived-looking key is stored in the `temporary` tier.",
    )
    .severity(Severity::High)
    .confidence(Confidence::Medium)
    .category(Category::Storage)
    .description(
        "`temporary` entries are deleted forever once their time to live expires; they \
         cannot be restored the way persistent entries can. Using the tier for keys \
         named like balances, configuration or ownership risks permanent state loss, \
         whereas caches and locks are exactly what it is for.",
    )
    .tags(&["storage", "temporary", "ttl"])
    .references(&[Reference::new(
        "Stellar docs: State archival",
        "https://developers.stellar.org/docs/learn/encyclopedia/storage/state-archival",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for op in &ctx.model().storage_ops {
            if op.tier != StorageTier::Temporary || !op.access.is_mutation() {
                continue;
            }
            let variant = op.key_variant().unwrap_or_default();
            // A cache, lock or other disposable value is exactly what the tier is for,
            // so only durable-looking keys are reported.
            if !looks_long_lived(variant) {
                continue;
            }
            sink.report(format!(
                "`{}` stores `{variant}` in the `temporary` tier, which is deleted on expiry",
                op.describe()
            ))
            .severity(Severity::High)
            .confidence(Confidence::Medium)
            .primary(op.site.file, op.site.span)
            .in_function(op.site.function.clone())
            .note(
                "Temporary entries are deleted forever once their TTL lapses, unlike \
                 persistent entries, which can be restored.",
            )
            .help("Use `persistent` storage and extend its TTL for anything that must survive.")
            .emit();
        }
    }
}

crate::declare_detector!(TemporaryStorageWrite);

/// `SSDK009`: persistent writes that never extend a TTL.
///
/// Persistent entries are archived once their TTL lapses. A contract that writes
/// state and never bumps it can find its own entries unavailable later.
#[derive(Debug, Default)]
pub struct MissingTtlExtension;

impl Detector for MissingTtlExtension {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK009"),
        "missing-ttl-extension",
        "Persistent entries are written without a matching TTL extension.",
    )
    .severity(Severity::Medium)
    .confidence(Confidence::Low)
    .category(Category::Storage)
    .description(
        "Every persistent entry has a time to live. A contract that writes persistent \
         state but never calls `extend_ttl`/`bump` risks the entry being archived, at \
         which point reads return `None` until the entry is restored.",
    )
    .tags(&["storage", "ttl", "archival"])
    .references(&[Reference::new(
        "Stellar docs: State archival",
        "https://developers.stellar.org/docs/learn/encyclopedia/storage/state-archival",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        let model = ctx.model();
        // The rule is about a contract that never maintains its persistent entries.
        // Extending a TTL from a dedicated keeper/`bump` entrypoint is the
        // recommended pattern, so an entrypoint-scoped check would flag healthy
        // contracts. Bail out as soon as *any* TTL extension exists.
        if model.extends_any_ttl() {
            return;
        }
        for entrypoint in ctx.entrypoints() {
            if entrypoint.is_constructor {
                continue;
            }
            let writes_persistent = model.has_transitive(&entrypoint.name, |name| {
                model
                    .storage_ops_in(name)
                    .any(|op| op.access.is_mutation() && op.tier == StorageTier::Persistent)
            });
            if !writes_persistent {
                continue;
            }
            sink.report(format!(
                "`{}` writes persistent entries but the contract never extends a TTL",
                entrypoint.name
            ))
            .primary(entrypoint.file, entrypoint.span)
            .in_function(entrypoint.name.clone())
            .note(
                "Persistent entries can be archived once their TTL lapses, making the \
                 contract's state unavailable until a restore is submitted.",
            )
            .help("Call `extend_ttl` or `bump` on the entries that must stay live.")
            .emit();
        }
    }
}

crate::declare_detector!(MissingTtlExtension);

/// `SSDK023`: a ledger entry that grows without bound and can hit the entry cap.
///
/// Ledger entries have a maximum serialized size (`NetworkLimits::max_entry_size_bytes`,
/// 64 KiB on mainnet). An entry that is read, appended to and written back grows on
/// every call until writes to it start failing, permanently bricking that key.
#[derive(Debug, Default)]
pub struct UnboundedEntryGrowth;

impl Detector for UnboundedEntryGrowth {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK023"),
        "unbounded-entry-growth",
        "A ledger entry grows without bound and can exceed the per-entry size limit.",
    )
    .severity(Severity::High)
    .confidence(Confidence::Medium)
    .category(Category::Storage)
    .description(
        "A single ledger entry may not exceed the per-entry size limit. An entry that \
         is read, appended to and written back (or appended to inside a loop) grows \
         on every call until the write is rejected, leaving the key unusable and any \
         state it held unreachable.",
    )
    .tags(&["storage", "unbounded", "state-bloat"])
    .references(&[Reference::new(
        "Stellar docs: State archival",
        "https://developers.stellar.org/docs/learn/encyclopedia/storage/state-archival",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        let model = ctx.model();
        for (key, ops) in model.storage_ops_by_key() {
            // Growth only matters for the durable tiers: a collection write to the
            // `temporary` tier is disposable by design.
            let writes = ops.iter().filter(|op| {
                op.access.is_mutation()
                    && op.collection_type.is_some()
                    && matches!(op.tier, StorageTier::Persistent | StorageTier::Instance)
            });
            for write in writes {
                // A write that replaces the value outright may well be a bounded
                // collection, so only the append shape is reported: the same key is
                // read in the same function, or the write sits inside a loop. Only a
                // `get` counts as the read — a `has` guard ("register once") or a
                // TTL query cannot feed the old value into the new one.
                let appends = write.site.in_loop
                    || ops.iter().any(|op| {
                        op.site.function == write.site.function && op.access == StorageAccess::Get
                    });
                if !appends {
                    continue;
                }
                let kind = write
                    .collection_type
                    .map(|collection| collection.name())
                    .unwrap_or("collection");
                let evidence = if write.site.in_loop {
                    "is written inside a loop"
                } else {
                    "is read and written back in the same function"
                };
                sink.report(format!(
                    "`{key}` stores a `{kind}` in the `{}` tier that {evidence}, so it grows without bound",
                    write.tier
                ))
                .primary(write.site.file, write.site.span)
                .in_function(write.site.function.clone())
                .note(
                    "A ledger entry is capped at the per-entry size limit (64 KiB on \
                     mainnet); once the write exceeds it, the key can no longer be \
                     updated and the state under it is unreachable.",
                )
                .help(
                    "Store one entry per element under a prefix key, or cap the \
                     collection and move overflow to separate entries.",
                )
                .emit();
            }
        }
    }
}

crate::declare_detector!(UnboundedEntryGrowth);

/// `SSDK035`: per-account data kept in the one entry every call loads.
///
/// All `instance` keys share a single ledger entry. If any user can add a key, the
/// entry grows with the number of users until it hits the size limit.
#[derive(Debug, Default)]
pub struct PerAccountInstanceData;

impl Detector for PerAccountInstanceData {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK035"),
        "per-account-data-in-instance-storage",
        "Any user can add their own key to `instance` storage.",
    )
    .severity(Severity::High)
    .confidence(Confidence::Medium)
    .category(Category::Storage)
    .description(
        "Every key in the `instance` tier is part of one ledger entry, which is loaded on \
         every call and may not exceed the per-entry size limit. When a key is built from \
         an address the caller chose, each new user makes that entry larger: every call \
         gets more expensive, and once the limit is reached no instance key can be \
         written. Keys that only an admin can add are not reported, and neither are \
         collections, which SSDK023 covers.",
    )
    .tags(&["storage", "instance", "state-bloat", "dos"])
    .references(&[Reference::new(
        "Stellar docs: State archival",
        "https://developers.stellar.org/docs/learn/encyclopedia/storage/state-archival",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for (entrypoint, flow) in judged_flows(ctx) {
            if flow.has_trusted_signer() || flow.verifies_proof {
                continue;
            }
            let found = flow.writes.iter().find_map(|write| {
                let account = write
                    .key
                    .params
                    .iter()
                    .find(|param| flow.addresses.contains(*param))?;
                // The flow does not record the tier, so look the write up by position.
                ctx.model()
                    .storage_ops
                    .iter()
                    .any(|op| {
                        op.site.file == write.place.file
                            && op.site.span == write.place.span
                            && op.tier == StorageTier::Instance
                            && op.access == StorageAccess::Set
                            && op.collection_type.is_none()
                    })
                    .then_some((write, account))
            });
            let Some((write, account)) = found else {
                continue;
            };
            sink.report(format!(
                "`{}` stores `{}` for each `{account}` in the `instance` tier, which is one \
                 entry shared by the whole contract",
                entrypoint.name, write.key.name
            ))
            .primary(entrypoint.file, entrypoint.span)
            .secondary(write.place.file, write.place.span)
            .label("each new address makes the instance entry larger")
            .in_function(entrypoint.name.clone())
            .note(
                "Anyone can call this with new addresses until the instance entry reaches \
                 its size limit (64 KiB on mainnet).",
            )
            .help("Keep per-account data in `persistent` storage, one entry per account.")
            .emit();
        }
    }
}

crate::declare_detector!(PerAccountInstanceData);

/// Whether a key variant name suggests state that must outlive its TTL.
///
/// Allowances are deliberately absent: SEP-41 tokens, including the Stellar Asset
/// Contract, keep them in `temporary` storage with an expiration ledger.
fn looks_long_lived(variant: &str) -> bool {
    const MARKERS: [&str; 9] = [
        "admin",
        "owner",
        "authority",
        "config",
        "root",
        "supply",
        "total",
        "balance",
        "reserve",
    ];
    let lower = variant.to_ascii_lowercase();
    MARKERS.iter().any(|marker| lower.contains(marker))
}
