//! Authorization rules that need to know *who* signed and *whose* data changed
//! (`SSDK027`, `SSDK030`, `SSDK033`, `SSDK034`).
//!
//! All four read [`EntrypointFlow`], which follows values through helpers, and all
//! four stay quiet when the flow is incomplete: an address or amount handed to
//! code outside the package is assumed to be checked there.

use crate::category::Category;
use crate::context::AnalysisContext;
use crate::detector::Detector;
use crate::finding::{FindingSink, ParameterRole};
use crate::model::flow::{name_has_word, LedgerWrite, TokenMove, BALANCE_WORDS};
use crate::model::{Entrypoint, EntrypointFlow, Origin};
use crate::rule::{DetectorMeta, Reference, RuleId};
use crate::severity::{Confidence, Severity};
use crate::syntax::{IntegerTy, ParamKind};

const AUTHORIZATION_DOCS: Reference = Reference::new(
    "Stellar docs: Authorization",
    "https://developers.stellar.org/docs/learn/encyclopedia/security/authorization",
);

/// Keys that hold the identity controlling the contract.
const IDENTITY_WORDS: &[&str] = &[
    "admin",
    "administrator",
    "owner",
    "governor",
    "governance",
    "authority",
    "superuser",
];

/// Keys only a privileged caller should set.
const PRIVILEGED_WORDS: &[&str] = &[
    "admin",
    "administrator",
    "owner",
    "governor",
    "governance",
    "authority",
    "superuser",
    "guardian",
    "operator",
    "minter",
    "role",
    "roles",
    "paused",
    "pause",
    "config",
    "fee",
    "fees",
    "oracle",
    "treasury",
    "whitelist",
    "allowlist",
    "blacklist",
    "denylist",
    "frozen",
    "threshold",
];

/// Keys that usually hold a setting, but can also hold data that users produce, such
/// as a last traded price. See [`is_setting`].
const SETTING_WORDS: &[&str] = &[
    "rate", "rates", "price", "prices", "limit", "limits", "cap", "interest", "setting", "settings",
];

/// Parameter names that claim a privilege. `owner` and `operator` are left out:
/// they usually name the owner of a balance or a token's approved spender.
const PRIVILEGED_SIGNERS: &[&str] = &[
    "admin",
    "administrator",
    "governor",
    "governance",
    "authority",
    "superuser",
    "guardian",
    "minter",
    "pauser",
];

/// First words of functions that replace an identity rather than set it up.
const SETTER_PREFIXES: &[&str] = &[
    "set", "update", "change", "transfer", "propose", "accept", "renounce", "rotate", "replace",
];

/// Flows worth judging: exported, not a deploy-time or authorization hook, and
/// fully evaluated.
fn judged_flows<'a>(
    ctx: &AnalysisContext<'a>,
) -> impl Iterator<Item = (&'a Entrypoint, &'a EntrypointFlow)> {
    let model = ctx.model();
    ctx.entrypoints()
        .filter(|entrypoint| !entrypoint.is_constructor && !entrypoint.is_check_auth)
        .filter_map(|entrypoint| Some((entrypoint, model.flow(entrypoint)?)))
        .filter(|(_, flow)| !flow.truncated)
}

/// Whether every signature only proves that the caller is who they claim to be.
fn only_self_signed(flow: &EntrypointFlow) -> bool {
    !flow.signers.is_empty() && !flow.has_trusted_signer() && !flow.verifies_proof
}

/// The write that stores a caller-chosen admin or owner, if there is one.
fn identity_write(flow: &EntrypointFlow) -> Option<&LedgerWrite> {
    flow.writes.iter().find(|write| {
        let Some(value) = &write.value else {
            return false;
        };
        let names_identity = write.key.has_word(IDENTITY_WORDS)
            || value
                .fields
                .iter()
                .any(|field| name_has_word(field, IDENTITY_WORDS));
        // `Owner(token_id)` is the owner of one item, not of the contract.
        write.key.params.is_empty()
            && !write.key.has_word(&["pending", "proposed"])
            && names_identity
            && value.params().next().is_some()
    })
}

/// Whether a branch depends on state that this same call sets, or on a flag that
/// says the contract is initialised.
fn has_once_guard(flow: &EntrypointFlow) -> bool {
    flow.opaque_guard
        || flow.guards.iter().any(|guard| {
            guard.params.is_empty()
                && (guard.has_word(&["init", "initialized", "initialised"])
                    || guard.has_word(IDENTITY_WORDS)
                    || flow.writes.iter().any(|write| write.key == *guard))
        })
}

fn is_setter(flow: &EntrypointFlow) -> bool {
    let first = flow.name.split('_').find(|word| !word.is_empty());
    first.is_some_and(|word| SETTER_PREFIXES.contains(&word))
}

/// Whether the entrypoint sets up the admin and can only do it once.
pub(super) fn is_guarded_initializer(flow: &EntrypointFlow) -> bool {
    !flow.truncated && identity_write(flow).is_some() && has_once_guard(flow)
}

/// A token movement whose cost falls on someone who did not agree to it: the
/// contract's own tokens sent (or approved) to an address the caller chose, or
/// an allowance granted to the contract spent on the caller's say-so.
pub(super) fn unapproved_token_move(flow: &EntrypointFlow) -> Option<&TokenMove> {
    if flow.truncated || flow.verifies_proof {
        return None;
    }
    flow.moves
        .iter()
        .find(|item| pays_out(item) || spends_allowance(item).is_some())
}

/// The contract's own tokens go to an address the caller chose.
pub(super) fn pays_out(item: &TokenMove) -> bool {
    let own = |value: &Option<crate::model::Value>| {
        value
            .as_ref()
            .is_some_and(|value| value.comes_from(&Origin::CurrentContract))
    };
    own(&item.from) && item.to.as_ref().and_then(|to| to.as_param()).is_some()
}

/// The parameter whose allowance to this contract is spent.
pub(super) fn spends_allowance(item: &TokenMove) -> Option<&str> {
    let by_contract = item
        .spender
        .as_ref()
        .is_some_and(|spender| spender.comes_from(&Origin::CurrentContract));
    by_contract
        .then(|| item.from.as_ref().and_then(|from| from.as_param()))
        .flatten()
}

/// `SSDK027`: one address signs, another one pays.
#[derive(Debug, Default)]
pub struct WrongAddressAuthorized;

impl Detector for WrongAddressAuthorized {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK027"),
        "wrong-address-authorized",
        "The address that loses value or data is not the one that signs.",
    )
    .severity(Severity::Critical)
    .confidence(Confidence::Medium)
    .category(Category::Auth)
    .description(
        "`require_auth` only protects the address it is called on. When an entrypoint \
         authorizes one parameter but lowers the balance, removes the entry or \
         overwrites the data of another, whoever controls the first address can act \
         on the second. Reported when every signer is an address the caller chose and \
         nothing links it to the affected address, such as an allowance keyed by both. \
         Helpers in the same package, fields of a struct parameter and entries of a \
         stored `Map` are followed. A plain `token.transfer(from, ..)` \
         is not reported, because the token itself requires `from` to sign.",
    )
    .tags(&["auth", "require-auth", "authorization"])
    .references(&[AUTHORIZATION_DOCS]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for (entrypoint, flow) in judged_flows(ctx) {
            if !only_self_signed(flow) {
                continue;
            }
            let written = flow
                .writes
                .iter()
                .filter_map(|write| Some((victim_of(flow, write)?, write.place)));
            let spent = flow.moves.iter().filter_map(|item| {
                let victim = spends_allowance(item)?;
                (!flow.is_signed_by(victim) && !is_linked(flow, victim))
                    .then_some((victim, item.place))
            });
            let Some((victim, place)) = written.chain(spent).next() else {
                continue;
            };
            let signer = &flow.signers[0];
            let signed = signer.address.params().next().unwrap_or("another address");
            sink.report(format!(
                "`{}` changes what belongs to `{victim}`, but only `{signed}` authorizes the call",
                entrypoint.name
            ))
            .primary(entrypoint.file, entrypoint.span)
            .secondary(signer.place.file, signer.place.span)
            .label(format!("`{signed}` signs here"))
            .secondary(place.file, place.span)
            .label(format!("`{victim}` is affected here"))
            .in_function(entrypoint.name.clone())
            .note(format!(
                "Anyone can pass their own address as `{signed}` and someone else's as `{victim}`."
            ))
            .help(format!(
                "Call `{victim}.require_auth()`, or check that `{victim}` approved `{signed}`."
            ))
            .involves(ParameterRole::Affected, victim)
            .emit();
        }
    }
}

crate::declare_detector!(WrongAddressAuthorized);

/// The unsigned address parameter that `write` takes something from.
pub(super) fn victim_of<'f>(flow: &EntrypointFlow, write: &'f LedgerWrite) -> Option<&'f str> {
    let value = write.value.as_ref();
    let adjusted = value.is_some_and(|value| value.is_adjustment());
    let debited = value.is_some_and(|value| value.decreased && !value.increased);
    if adjusted && !debited {
        return None; // Crediting someone needs no permission from them.
    }
    // Granting a role or changing a setting is about the signer's privilege: SSDK033.
    if write.key.has_word(PRIVILEGED_WORDS) || is_setting(flow, write) {
        return None;
    }
    let victim = write
        .key
        .params
        .iter()
        .find(|param| flow.addresses.contains(*param) && !flow.is_signed_by(param))
        .map(String::as_str)?;
    if write
        .key
        .params
        .iter()
        .any(|param| flow.is_signed_by(param))
    {
        // An entry shared by both, e.g. `Follower(target, follower)`. Only an
        // allowance the spender writes for itself is known to be wrong.
        let self_granted = write.key.has_word(&["allowance", "allowances", "approval"])
            && value.is_some()
            && !adjusted
            && write.key.params.first().map(String::as_str) == Some(victim);
        return self_granted.then_some(victim);
    }
    (!is_linked(flow, victim)).then_some(victim)
}

/// Whether the call consults an entry keyed by both a signer and `victim`.
fn is_linked(flow: &EntrypointFlow, victim: &str) -> bool {
    flow.reads
        .iter()
        .any(|key| key.mentions(victim) && key.params.iter().any(|param| flow.is_signed_by(param)))
}

/// `SSDK030`: an initializer that anyone can run again.
#[derive(Debug, Default)]
pub struct ReinitializableContract;

impl Detector for ReinitializableContract {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK030"),
        "reinitializable-contract",
        "An initializer sets the admin or owner and can be called again.",
    )
    .severity(Severity::Critical)
    .confidence(Confidence::Medium)
    .category(Category::AccessControl)
    .description(
        "Unlike `__constructor`, an `init` function is an ordinary entrypoint: it can be \
         called at any time by anyone. If it stores an admin or owner without first \
         checking that the contract is not initialised, a later caller replaces the \
         admin. `admin.require_auth()` on the new admin does not help, because the \
         attacker signs for themselves.",
    )
    .tags(&["auth", "initialization", "admin"])
    .references(&[Reference::new(
        "Stellar docs: Contract constructors",
        "https://developers.stellar.org/docs/build/guides/conventions/constructor",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for (entrypoint, flow) in judged_flows(ctx) {
            if flow.has_trusted_signer() || flow.verifies_proof || is_setter(flow) {
                continue;
            }
            let Some(write) = identity_write(flow) else {
                continue;
            };
            if has_once_guard(flow) {
                continue;
            }
            let mut report = sink
                .report(format!(
                    "`{}` stores `{}` with no check that the contract is already initialised",
                    entrypoint.name, write.key.name
                ))
                .primary(entrypoint.file, entrypoint.span)
                .secondary(write.place.file, write.place.span)
                .label("the previous value is replaced here")
                .in_function(entrypoint.name.clone())
                .note("Anyone can call it again after deployment and take over the contract.")
                .help(
                    "Move the setup into `__constructor`, or reject the call when the key \
                 already exists.",
                );
            for param in write.value.iter().flat_map(|value| value.params()) {
                report = report.involves(ParameterRole::NewAdmin, param);
            }
            report.emit();
        }
    }
}

crate::declare_detector!(ReinitializableContract);

/// `SSDK033`: a privileged action by a signer nobody checked.
#[derive(Debug, Default)]
pub struct UnverifiedPrivilegedCaller;

impl Detector for UnverifiedPrivilegedCaller {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK033"),
        "unverified-privileged-caller",
        "A privileged action accepts any signer.",
    )
    .severity(Severity::Critical)
    .confidence(Confidence::Medium)
    .category(Category::AccessControl)
    .description(
        "`caller.require_auth()` proves that the caller controls `caller`; it does not \
         prove that `caller` is the admin. When an entrypoint pauses the contract, \
         changes its configuration, grants a role, upgrades the code or pays out the \
         contract's tokens, the signer must be loaded from the ledger or compared with \
         a stored admin, owner or role. A comparison that turns the admin away and lets \
         everyone else in is reported too. Privileged keys are recognised by name.",
    )
    .tags(&["auth", "access-control", "admin"])
    .references(&[AUTHORIZATION_DOCS]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for (entrypoint, flow) in judged_flows(ctx) {
            if !only_self_signed(flow) {
                continue;
            }
            let inverted = flow.inverted_check();
            // Setting up the first admin has nobody to compare with: SSDK030.
            if inverted.is_none()
                && identity_write(flow).is_some()
                && (has_once_guard(flow) || !is_setter(flow))
            {
                continue;
            }
            let signer = &flow.signers[0];
            let signed = signer.address.params().next().unwrap_or("the signer");
            let Some((action, place)) = privileged_action(flow, signed) else {
                continue;
            };
            let (problem, note) = match inverted {
                Some(signed) => (
                    format!("the check on `{signed}` is the wrong way round"),
                    format!(
                        "The call fails when `{signed}` matches the stored address and goes \
                         on for everyone else."
                    ),
                ),
                None => (
                    format!("`{signed}` is never compared with a stored admin, owner or role"),
                    format!(
                        "The caller chooses `{signed}`, so a stranger can pass their own \
                         address and sign for it."
                    ),
                ),
            };
            sink.report(format!("`{}` {action}, but {problem}", entrypoint.name))
                .primary(entrypoint.file, entrypoint.span)
                .secondary(signer.place.file, signer.place.span)
                .label("any address can sign here")
                .secondary(place.file, place.span)
                .label("the privileged action")
                .in_function(entrypoint.name.clone())
                .note(note)
                .help(
                    "Load the admin from storage and call `require_auth` on it, or compare the \
                 signer with it first.",
                )
                .emit();
        }
    }
}

crate::declare_detector!(UnverifiedPrivilegedCaller);

/// What the entrypoint does that an arbitrary signer should not be able to do.
fn privileged_action(
    flow: &EntrypointFlow,
    signed: &str,
) -> Option<(String, crate::model::flow::Place)> {
    if let Some(place) = flow.upgrades.first() {
        return Some(("replaces the contract's code".to_string(), *place));
    }
    let setting = flow.writes.iter().find(|write| {
        let own_entry = write
            .key
            .params
            .iter()
            .any(|param| flow.is_signed_by(param));
        // `Fees += fee` is bookkeeping; `Fee = fee` is configuration.
        let adjusted = write
            .value
            .as_ref()
            .is_some_and(|value| value.is_adjustment());
        // `Owner(id)` that is only set while it is free takes nothing from anyone.
        let claims_free_entry = !write.key.params.is_empty() && flow.guards.contains(&write.key);
        (write.key.has_word(PRIVILEGED_WORDS) || is_setting(flow, write))
            && !own_entry
            && !adjusted
            && !claims_free_entry
    });
    if let Some(write) = setting {
        return Some((format!("writes `{}`", write.key.name), write.place));
    }
    if name_has_word(signed, PRIVILEGED_SIGNERS) {
        if let Some(write) = flow.writes.first() {
            return Some((format!("writes `{}`", write.key.name), write.place));
        }
    }
    // Paying a caller is normal when the ledger or an incoming payment entitles
    // them to it.
    let entitled = flow.reads.iter().any(|key| !key.params.is_empty())
        || flow.writes.iter().any(|write| !write.key.params.is_empty())
        || flow.moves.iter().any(|item| {
            let own = item
                .from
                .as_ref()
                .is_some_and(|from| from.comes_from(&Origin::CurrentContract));
            !own
        });
    if entitled {
        return None;
    }
    flow.moves
        .iter()
        .find(|item| pays_out(item))
        .map(|item| ("sends the contract's own tokens".to_string(), item.place))
}

/// Whether a write replaces a contract setting with a value the caller chose.
///
/// The name alone is not enough here: `Price(listing)` is the seller's to choose, and a
/// price computed from the ledger is data. So the key must be one global entry, or the
/// function a setter, and the value must come from the caller only.
fn is_setting(flow: &EntrypointFlow, write: &LedgerWrite) -> bool {
    let chosen = write.value.as_ref().is_some_and(|value| {
        value.params().next().is_some()
            && value.ledger_keys().next().is_none()
            && !value.comes_from(&Origin::Opaque)
    });
    write.key.has_word(SETTING_WORDS) && chosen && (write.key.params.is_empty() || is_setter(flow))
}

/// `SSDK034`: a caller-supplied amount that may be negative.
#[derive(Debug, Default)]
pub struct UncheckedAmountSign;

impl Detector for UncheckedAmountSign {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK034"),
        "unchecked-amount-sign",
        "A caller-supplied `i128` changes a balance without a check that it is positive.",
    )
    .severity(Severity::High)
    .confidence(Confidence::Medium)
    .category(Category::Arithmetic)
    .description(
        "Soroban amounts are `i128`, which is signed. Adding a negative amount to a \
         balance lowers it, and subtracting one raises it, so a transfer of a negative \
         amount moves tokens backwards. Checking `balance >= amount` does not help: \
         every balance is larger than a negative number. An amount that is also passed \
         to a token contract is not reported, because SEP-41 tokens reject negative \
         amounts and the whole call reverts.",
    )
    .tags(&["arithmetic", "amount", "input-validation"])
    .references(&[Reference::new(
        "SEP-41: Soroban token interface",
        "https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0041.md",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for (entrypoint, flow) in judged_flows(ctx) {
            // An admin who passes a negative amount only hurts their own contract.
            if flow.has_trusted_signer() {
                continue;
            }
            for param in &entrypoint.params {
                if param.kind != ParamKind::Integer(IntegerTy::I128)
                    || flow.sign_checked.contains(&param.name)
                {
                    continue;
                }
                let reached = flow.writes.iter().find(|write| {
                    write.value.as_ref().is_some_and(|value| {
                        value.params().any(|name| name == param.name)
                            && (value.is_adjustment() || write.key.has_word(BALANCE_WORDS))
                    })
                });
                let Some(write) = reached else {
                    continue;
                };
                let mut report = sink
                    .report(format!(
                        "`{}` applies `{}` to `{}` without checking that it is positive",
                        entrypoint.name, param.name, write.key.name
                    ))
                    .primary(entrypoint.file, entrypoint.span)
                    .secondary(write.place.file, write.place.span)
                    .label(format!("`{}` reaches the ledger here", param.name))
                    .in_function(entrypoint.name.clone())
                    .note("A negative amount reverses the direction of the change.")
                    .help(format!(
                        "Reject the call when `{} <= 0` before using it.",
                        param.name
                    ))
                    .involves(ParameterRole::Amount, param.name.clone());
                for name in &write.key.params {
                    if flow.addresses.contains(name) {
                        report = report.involves(ParameterRole::Affected, name.clone());
                    }
                }
                report.emit();
            }
        }
    }
}

crate::declare_detector!(UncheckedAmountSign);
