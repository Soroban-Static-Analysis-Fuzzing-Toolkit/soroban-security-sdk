//! Authorization detectors (`SSDK001`, `SSDK010`).

use crate::category::Category;
use crate::context::AnalysisContext;
use crate::detector::Detector;
use crate::finding::{FindingSink, ParameterRole};
use crate::model::AuthKind;
use crate::rule::{DetectorMeta, Reference, RuleId};
use crate::severity::{Confidence, Severity};

use super::access::{
    is_guarded_initializer, pays_out, spends_allowance, unapproved_token_move, victim_of,
};
use super::writes_state;

/// `SSDK001`: a state-changing entrypoint with no authorization check.
///
/// Soroban has no implicit sender. A contract that mutates ledger state without
/// calling `require_auth` on some `Address` lets any caller perform the mutation.
/// Moving tokens is a mutation too: it changes the token contract's ledger.
#[derive(Debug, Default)]
pub struct MissingRequireAuth;

impl Detector for MissingRequireAuth {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK001"),
        "missing-require-auth",
        "A state-changing entrypoint never authorizes a caller.",
    )
    .severity(Severity::High)
    .confidence(Confidence::Medium)
    .category(Category::Auth)
    .description(
        "Soroban does not expose a caller identity the way most chains do; a contract \
         must ask the host to authorize an `Address` explicitly. An entrypoint that \
         writes to storage but never calls `require_auth` (directly or through a \
         helper) is therefore callable by anyone. Sending the contract's own tokens to \
         an address the caller chose counts as a state change even when nothing is \
         written to storage. An initializer that can only run once is not reported.",
    )
    .tags(&["auth", "require-auth", "authorization"])
    .references(&[Reference::new(
        "Stellar docs: Authorization",
        "https://developers.stellar.org/docs/learn/encyclopedia/security/authorization",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        let model = ctx.model();
        for entrypoint in ctx.entrypoints() {
            // The constructor runs at deploy time and `__check_auth` is the
            // authorization hook itself, so neither is expected to authorize.
            if entrypoint.is_constructor || entrypoint.is_check_auth {
                continue;
            }
            if model.has_transitive_auth(&entrypoint.name) {
                continue;
            }
            let flow = model.flow(entrypoint);
            let (effect, place) = if writes_state(model, &entrypoint.name) {
                // Setting up the first admin has nobody to authorize it, and the
                // guard stops everyone after that.
                if flow.is_some_and(is_guarded_initializer) {
                    continue;
                }
                ("changes ledger state", None)
            } else if let Some(item) = flow.and_then(unapproved_token_move) {
                ("moves tokens it holds or may spend", Some(item.place))
            } else {
                continue;
            };
            let mut report = sink
                .report(format!(
                    "`{}` {effect} without authorizing any address",
                    entrypoint.name
                ))
                .primary(entrypoint.file, entrypoint.span);
            if let Some(place) = place {
                report = report
                    .secondary(place.file, place.span)
                    .label("the caller chooses who receives the tokens");
            }
            if let Some(flow) = flow {
                let owner = flow
                    .writes
                    .iter()
                    .find_map(|write| victim_of(entrypoint, flow, write))
                    .or_else(|| flow.moves.iter().find_map(spends_allowance));
                if let Some(owner) = owner {
                    report = report.involves(ParameterRole::Affected, owner);
                }
                let recipient = flow
                    .moves
                    .iter()
                    .filter(|item| pays_out(item))
                    .find_map(|item| item.to.as_ref()?.as_param());
                if let Some(recipient) = recipient {
                    report = report.involves(ParameterRole::Recipient, recipient);
                }
            }
            report
                .in_function(entrypoint.name.clone())
                .note(
                    "No `require_auth` call is reachable from this entrypoint, so any \
                     caller can invoke it.",
                )
                .help(
                    "Add `<address>.require_auth()` (or `env.require_auth(&address)`) before \
                     the first state change.",
                )
                .emit();
        }
    }
}

crate::declare_detector!(MissingRequireAuth);

/// `SSDK010`: a custom-account `__check_auth` that never verifies a signature.
///
/// `__check_auth` receives caller-supplied signature payloads. An implementation
/// that does not verify them authorizes every operation, which turns the account
/// into a public wallet.
#[derive(Debug, Default)]
pub struct CheckAuthWithoutVerification;

impl Detector for CheckAuthWithoutVerification {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK010"),
        "check-auth-without-verification",
        "`__check_auth` does not verify a signature or credential.",
    )
    .severity(Severity::Critical)
    .confidence(Confidence::Medium)
    .category(Category::AccessControl)
    .description(
        "A custom account implements `__check_auth` to validate the signatures the \
         host forwards with an authorization entry. If the hook returns success \
         without verifying anything, every operation on the account is authorized.",
    )
    .tags(&["auth", "custom-account", "check-auth"])
    .references(&[Reference::new(
        "Stellar docs: Custom accounts",
        "https://developers.stellar.org/docs/learn/encyclopedia/security/authorization",
    )]);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        let model = ctx.model();
        for entrypoint in ctx.entrypoints().filter(|entry| entry.is_check_auth) {
            // A signature check, or handing the decision to another account with
            // `require_auth`/`delegate_auth`, both count as verification.
            let verifies = model.has_transitive(&entrypoint.name, |name| {
                model.auth_in(name).any(|check| {
                    check.kind == AuthKind::VerifySignature
                        || check.kind.establishes_authorization()
                })
            });
            if verifies {
                continue;
            }
            // Delegating to a library outside this package (e.g. a shared
            // smart-account implementation) cannot be judged from here.
            let delegates = model.has_transitive(&entrypoint.name, |name| {
                model
                    .external_calls
                    .get(name)
                    .is_some_and(|calls| !calls.is_empty())
            });
            if delegates {
                continue;
            }
            sink.report(format!(
                "`{}` never verifies a signature or credential",
                entrypoint.name
            ))
            .primary(entrypoint.file, entrypoint.span)
            .in_function(entrypoint.name.clone())
            .note(
                "Returning without verifying the supplied signature payloads makes the \
                 account authorize every operation.",
            )
            .help(
                "Verify each signature against the signer's key (for example with \
                 `env.crypto().ed25519_verify`) before returning success.",
            )
            .emit();
        }
    }
}

crate::declare_detector!(CheckAuthWithoutVerification);
