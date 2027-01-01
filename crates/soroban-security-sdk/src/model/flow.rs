//! Where values come from, followed through helper functions.
//!
//! The rest of the model answers "does this function call `require_auth`?". The
//! authorization rules need more: *whose* signature is it, *whose* balance goes
//! down, and is the signer ever compared with a stored admin. This pass answers
//! those by evaluating each entrypoint symbolically. Every expression becomes a
//! [`Value`] that remembers its [`Origin`]s — an entrypoint parameter, a ledger
//! entry, the contract itself — and calls to functions in the same package are
//! evaluated in place with their parameters bound to the caller's arguments, so
//! `authorize(&env, &owner)` is an authorization of `owner` whatever the helper
//! calls its parameter.
//!
//! # Limits
//!
//! - Branches are not separated: a check in one arm counts for the whole call.
//!   That loses some bugs and avoids reporting correct code. The exception is a
//!   comparison that turns the matching address away, which vouches for nobody. It
//!   is only recognised where the comparison is made, not through a helper that
//!   returns `bool`.
//! - A struct defined in another package has fields of unknown type.
//! - A call that cannot be resolved to one function in the package is opaque. An
//!   address or amount handed to it is assumed to be checked there
//!   ([`EntrypointFlow::vetted`], [`EntrypointFlow::sign_checked`]).
//! - Work per entrypoint is bounded. When the bound is hit
//!   [`EntrypointFlow::truncated`] is set and rules must not conclude that
//!   something is missing.

use std::collections::{BTreeSet, HashMap, HashSet};

use syn::punctuated::Punctuated;
use syn::{Expr, Pat, Stmt};

use crate::source::{FileId, SourceMap};
use crate::span::SourceSpan;
use crate::syntax::attrs::{attr_name, is_test};
use crate::syntax::exprs::unwrap_refs;
use crate::syntax::functions::{classify_type, params_of};
use crate::syntax::paths::{canonical, last_segment};
use crate::syntax::{IntegerTy, ParamKind};

/// Expressions evaluated per entrypoint before the pass gives up.
const MAX_STEPS: usize = 50_000;
/// Nested helper calls followed from an entrypoint.
const MAX_DEPTH: usize = 12;
/// Changes remembered for one stored map.
const MAX_MAP_CHANGES: usize = 32;
/// Nested expressions followed inside one function.
const MAX_NESTING: usize = 120;

/// Where a value ultimately comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    /// An entrypoint parameter, or a field of one: `from`, `request.user`.
    Param(String),
    /// A ledger entry.
    Storage(LedgerKey),
    /// `env.current_contract_address()`.
    CurrentContract,
    /// A literal or a constant, by its text.
    Constant(String),
    /// Something this pass cannot see into.
    Opaque,
}

/// A ledger key, reduced to what the rules compare.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LedgerKey {
    /// Name of the key: the enum variant, constant or symbol text.
    pub name: String,
    /// Entrypoint parameters the key is built from, in order.
    pub params: Vec<String>,
}

impl LedgerKey {
    /// Whether the key is built from this parameter (or one of its fields).
    pub fn mentions(&self, param: &str) -> bool {
        self.params.iter().any(|name| is_part_of(param, name))
    }

    /// Whether one of the words in the key's name is in `words`.
    ///
    /// Names are split on `_` and case changes, so `fee` matches `ProtocolFee`
    /// but not `Feed`.
    pub fn has_word(&self, words: &[&str]) -> bool {
        name_has_word(&self.name, words)
    }
}

/// Whether `param` is `whole` or a field of it: `request.user` is part of `request`.
fn is_part_of(param: &str, whole: &str) -> bool {
    param
        .strip_prefix(whole)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Whether one of the words in an identifier is in `words`.
pub fn name_has_word(name: &str, words: &[&str]) -> bool {
    let mut current = String::new();
    let mut previous_lower = false;
    for character in name.chars().chain(std::iter::once('_')) {
        let boundary = !character.is_alphanumeric() || (character.is_uppercase() && previous_lower);
        if boundary && !current.is_empty() {
            if words.contains(&current.as_str()) {
                return true;
            }
            current.clear();
        }
        if character.is_alphanumeric() {
            current.extend(character.to_lowercase());
        }
        previous_lower = character.is_lowercase() || character.is_numeric();
    }
    false
}

/// A symbolic value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Value {
    /// Everything the value was computed from.
    pub origins: BTreeSet<Origin>,
    /// Something was subtracted from a ledger entry on the way here.
    pub decreased: bool,
    /// Something was added to a ledger entry on the way here.
    pub increased: bool,
    /// Struct fields set from a parameter, e.g. `admin` in `Config { admin }`.
    pub fields: BTreeSet<String>,
    /// Elements of a tuple, array, `vec![]`, constructor or struct, in order.
    items: Vec<Value>,
    /// Field names of `items`, when the value is a struct built in this package.
    item_names: Vec<String>,
    /// Entries changed with `map.set(key, value)` or `map.remove(key)`.
    changes: Vec<MapChange>,
    /// Constructor the value was built with, e.g. `Balance`; names a ledger key.
    constructor: Option<String>,
    handle: Handle,
}

/// One entry of a map that was changed in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MapChange {
    /// Entrypoint parameters the entry's key is built from, in order.
    params: Vec<String>,
    /// New value; `None` for a removal.
    value: Option<Value>,
}

/// Values that stand for an SDK object rather than data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Handle {
    #[default]
    None,
    Env,
    Storage,
    Client,
}

impl Value {
    fn of(origin: Origin) -> Self {
        Value {
            origins: BTreeSet::from([origin]),
            ..Value::default()
        }
    }

    fn handle(handle: Handle) -> Self {
        Value {
            handle,
            ..Value::default()
        }
    }

    fn absorb(&mut self, other: &Value) {
        self.origins.extend(other.origins.iter().cloned());
        self.decreased |= other.decreased;
        self.increased |= other.increased;
        self.fields.extend(other.fields.iter().cloned());
        // Either of two structs: a field is no longer one known value.
        if !other.origins.is_empty() {
            self.item_names.clear();
        }
        for change in &other.changes {
            self.record(change.clone());
        }
    }

    fn record(&mut self, change: MapChange) {
        if self.changes.len() < MAX_MAP_CHANGES && !self.changes.contains(&change) {
            self.changes.push(change);
        }
    }

    /// The value on its own, without the map or struct it was taken from.
    fn detached(mut self) -> Self {
        self.changes.clear();
        self.forget_items();
        self
    }

    fn join<'v>(values: impl IntoIterator<Item = &'v Value>) -> Self {
        let mut joined = Value::default();
        for value in values {
            joined.absorb(value);
        }
        joined
    }

    /// Parameters the value depends on directly (not through a ledger key).
    pub fn params(&self) -> impl Iterator<Item = &str> {
        self.origins.iter().filter_map(|origin| match origin {
            Origin::Param(name) => Some(name.as_str()),
            _ => None,
        })
    }

    /// Ledger entries the value was read from.
    pub fn ledger_keys(&self) -> impl Iterator<Item = &LedgerKey> {
        self.origins.iter().filter_map(|origin| match origin {
            Origin::Storage(key) => Some(key),
            _ => None,
        })
    }

    /// One field of a struct: `request.user` of a parameter, or the value the field
    /// was given when the struct was built here.
    fn field(&self, name: &str) -> Value {
        if let Some(index) = self.item_names.iter().position(|item| item == name) {
            if let Some(item) = self.items.get(index) {
                return item.clone();
            }
        }
        if let Some(param) = self.as_param() {
            return Value::of(Origin::Param(format!("{param}.{name}")));
        }
        let mut whole = self.clone();
        whole.forget_items();
        whole
    }

    /// Stop telling the elements apart; `origins` still covers all of them.
    fn forget_items(&mut self) {
        self.items.clear();
        self.item_names.clear();
    }

    /// The parameter this value is, when it is nothing else.
    pub fn as_param(&self) -> Option<&str> {
        match self.origins.first() {
            Some(Origin::Param(name)) if self.origins.len() == 1 => Some(name),
            _ => None,
        }
    }

    /// Whether the value is, or was derived from, `origin`.
    pub fn comes_from(&self, origin: &Origin) -> bool {
        self.origins.contains(origin)
    }

    /// Whether a ledger entry was adjusted rather than replaced.
    pub fn is_adjustment(&self) -> bool {
        self.decreased || self.increased
    }
}

/// A place in the source that a fact was observed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// File of the expression.
    pub file: FileId,
    /// Span of the expression.
    pub span: SourceSpan,
}

/// An address that signs the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The authorized address.
    pub address: Value,
    /// The `require_auth` call.
    pub place: Place,
    /// Authorized by a macro such as `#[only_owner]`, which also checks the role.
    pub role_checked: bool,
}

/// A ledger write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerWrite {
    /// Key being written.
    pub key: LedgerKey,
    /// Value being stored; `None` for a removal.
    pub value: Option<Value>,
    /// The `set` or `remove` call.
    pub place: Place,
}

/// A token movement through a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMove {
    /// Client method: `transfer`, `transfer_from`, `burn`, ...
    pub method: String,
    /// Address whose allowance is used, for the `*_from` methods.
    pub spender: Option<Value>,
    /// Address the tokens leave.
    pub from: Option<Value>,
    /// Address that receives them (or the approval).
    pub to: Option<Value>,
    /// The call.
    pub place: Place,
}

/// What one entrypoint does, with every fact traced back to its parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntrypointFlow {
    /// Contract type name.
    pub contract: String,
    /// Entrypoint name.
    pub name: String,
    /// Addresses that authorize the call.
    pub signers: Vec<Signer>,
    /// Ledger writes.
    pub writes: Vec<LedgerWrite>,
    /// Ledger keys that are read or probed.
    pub reads: BTreeSet<LedgerKey>,
    /// Ledger keys that decide a branch or an assertion.
    pub guards: BTreeSet<LedgerKey>,
    /// Token movements.
    pub moves: Vec<TokenMove>,
    /// Calls that replace the contract's code.
    pub upgrades: Vec<Place>,
    /// Addresses among the parameters that ledger keys are built from, including
    /// fields of a struct parameter: `from`, `request.from`.
    pub addresses: BTreeSet<String>,
    /// `i128` parameters that reach a ledger write, including fields of a struct
    /// parameter: `amount`, `request.amount`.
    pub amounts: BTreeSet<String>,
    /// Address parameters compared with something the caller does not choose, or
    /// handed to code this pass cannot see.
    pub vetted: BTreeSet<String>,
    /// Address parameters whose *matching* value is turned away, as in
    /// `if caller == admin { panic!() }`. That check lets every other address in.
    pub turned_away: BTreeSet<String>,
    /// Parameters compared with a lower bound, or handed to code that this pass
    /// cannot see or that rejects negative amounts itself.
    pub sign_checked: BTreeSet<String>,
    /// Whether a signature, hash or proof is verified, here or by code outside the
    /// package whose name says so (`verifier.verify_proof(..)`).
    pub verifies_proof: bool,
    /// Whether a branch depends on code this pass cannot see.
    pub opaque_guard: bool,
    /// Whether the analysis budget ran out.
    pub truncated: bool,
}

impl EntrypointFlow {
    /// Whether this signature proves more than "the caller is who they say".
    ///
    /// A signer is trusted when its address was not chosen by the caller (it was
    /// loaded from the ledger, or is the contract itself), or when it was chosen
    /// by the caller but then compared with something that was not.
    pub fn is_trusted(&self, signer: &Signer) -> bool {
        signer.role_checked
            || signer.address.params().next().is_none()
            || signer
                .address
                .origins
                .iter()
                .any(|origin| !matches!(origin, Origin::Param(_) | Origin::Constant(_)))
            || signer.address.params().any(|param| {
                self.vetted.iter().any(|whole| is_part_of(param, whole))
                    || self.reads.iter().any(|key| {
                        // `has(Role(caller))` is a membership test; reading an
                        // entry that is then rewritten is ordinary bookkeeping.
                        key.mentions(param)
                            && !key.has_word(BALANCE_WORDS)
                            && !self.writes.iter().any(|write| write.key.name == key.name)
                    })
            })
    }

    /// Whether any signer is trusted.
    pub fn has_trusted_signer(&self) -> bool {
        self.signers.iter().any(|signer| self.is_trusted(signer))
    }

    /// Whether a parameter, or the struct it is a field of, is known not to be
    /// negative. See [`EntrypointFlow::sign_checked`].
    pub fn is_sign_checked(&self, param: &str) -> bool {
        self.sign_checked
            .iter()
            .any(|whole| is_part_of(param, whole))
    }

    /// The signer that is compared with a stored address the wrong way round.
    pub fn inverted_check(&self) -> Option<&str> {
        self.signers
            .iter()
            .flat_map(|signer| signer.address.params())
            .find(|param| self.turned_away.contains(*param))
    }

    /// Whether this parameter signs the call.
    pub fn is_signed_by(&self, param: &str) -> bool {
        self.signers
            .iter()
            .any(|signer| signer.address.params().any(|name| is_part_of(param, name)))
    }
}

/// Words that mark a ledger key as holding an amount.
pub const BALANCE_WORDS: &[&str] = &[
    "balance",
    "balances",
    "allowance",
    "stake",
    "staked",
    "stakes",
    "deposit",
    "deposits",
    "deposited",
    "supply",
    "shares",
    "share",
    "liquidity",
    "reserve",
    "reserves",
    "collateral",
    "debt",
    "total",
];

/// A function that can be evaluated.
struct Function<'a> {
    file: FileId,
    /// `Self` type of the enclosing impl.
    owner: Option<String>,
    /// Module names the function can be addressed through: the file stem (or the
    /// directory of a `mod.rs`) and any inline modules.
    modules: Vec<String>,
    attrs: &'a [syn::Attribute],
    sig: &'a syn::Signature,
    block: &'a syn::Block,
    exported: bool,
}

/// Evaluate every entrypoint.
pub(crate) fn build(
    sources: &SourceMap,
    skip: &HashSet<FileId>,
    include_tests: bool,
) -> Vec<EntrypointFlow> {
    let mut functions = Vec::new();
    for source in sources.iter() {
        if skip.contains(&source.id()) {
            continue;
        }
        let path = source.path();
        let stem = path.file_stem().and_then(|stem| stem.to_str());
        let module = match stem {
            Some("mod") => path
                .parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str()),
            other => other,
        };
        let modules: Vec<String> = module.map(str::to_string).into_iter().collect();
        collect(
            &source.syntax().items,
            source.id(),
            &modules,
            include_tests,
            &mut functions,
        );
    }
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, function) in functions.iter().enumerate() {
        by_name
            .entry(function.sig.ident.to_string())
            .or_default()
            .push(index);
    }
    let mut structs = Structs::default();
    for source in sources.iter() {
        if !skip.contains(&source.id()) {
            structs.collect(&source.syntax().items);
        }
    }
    let package = Package {
        functions,
        by_name,
        structs,
    };
    package
        .functions
        .iter()
        .enumerate()
        .filter(|(_, function)| function.exported)
        .map(|(index, _)| Evaluator::run(&package, index))
        .collect()
}

fn collect<'a>(
    items: &'a [syn::Item],
    file: FileId,
    modules: &[String],
    include_tests: bool,
    out: &mut Vec<Function<'a>>,
) {
    let skipped = |attrs: &[syn::Attribute]| !include_tests && is_test(attrs);
    for item in items {
        match item {
            syn::Item::Fn(item) if !skipped(&item.attrs) => out.push(Function {
                file,
                owner: None,
                modules: modules.to_vec(),
                attrs: &item.attrs,
                sig: &item.sig,
                block: &item.block,
                exported: false,
            }),
            syn::Item::Impl(block) if !skipped(&block.attrs) => {
                let owner = match &*block.self_ty {
                    syn::Type::Path(path) => last_segment(&path.path).map(|name| name.to_string()),
                    _ => None,
                };
                let contract = block
                    .attrs
                    .iter()
                    .any(|attr| attr_name(attr).as_deref() == Some("contractimpl"));
                for inner in &block.items {
                    let syn::ImplItem::Fn(method) = inner else {
                        continue;
                    };
                    if skipped(&method.attrs) {
                        continue;
                    }
                    let public =
                        matches!(method.vis, syn::Visibility::Public(_)) || block.trait_.is_some();
                    out.push(Function {
                        file,
                        owner: owner.clone(),
                        modules: modules.to_vec(),
                        attrs: &method.attrs,
                        sig: &method.sig,
                        block: &method.block,
                        exported: contract && public && method.sig.receiver().is_none(),
                    });
                }
            }
            syn::Item::Mod(module) if !skipped(&module.attrs) => {
                if let Some((_, nested)) = &module.content {
                    let mut path = modules.to_vec();
                    path.push(module.ident.to_string());
                    collect(nested, file, &path, include_tests, out);
                }
            }
            _ => {}
        }
    }
}

struct Package<'a> {
    functions: Vec<Function<'a>>,
    by_name: HashMap<String, Vec<usize>>,
    structs: Structs<'a>,
}

/// Field types of the structs in the package, by struct name.
#[derive(Default)]
struct Structs<'a> {
    by_name: HashMap<String, Vec<&'a syn::ItemStruct>>,
}

impl<'a> Structs<'a> {
    fn collect(&mut self, items: &'a [syn::Item]) {
        for item in items {
            match item {
                syn::Item::Struct(item) => {
                    let known = self.by_name.entry(item.ident.to_string()).or_default();
                    known.push(item);
                }
                syn::Item::Mod(module) => {
                    if let Some((_, nested)) = &module.content {
                        self.collect(nested);
                    }
                }
                _ => {}
            }
        }
    }

    /// What following `fields` from a value of type `ty` ends at, if it is known.
    ///
    /// A `Vec<T>` stands for its elements, because iterating it keeps the
    /// parameter's name. Two structs with one name must agree.
    fn kind(&self, ty: &syn::Type, fields: &[&str]) -> Option<ParamKind> {
        let Some((first, rest)) = fields.split_first() else {
            return Some(classify_type(ty));
        };
        let ty = match ty {
            syn::Type::Reference(inner) => &*inner.elem,
            other => other,
        };
        let syn::Type::Path(path) = ty else {
            return None;
        };
        let segment = path.path.segments.last()?;
        if segment.ident == "Vec" {
            let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
                return None;
            };
            return match arguments.args.first() {
                Some(syn::GenericArgument::Type(element)) => self.kind(element, fields),
                _ => None,
            };
        }
        let mut kinds = self
            .by_name
            .get(&segment.ident.to_string())?
            .iter()
            .map(|item| {
                let field = item
                    .fields
                    .iter()
                    .find(|field| field.ident.as_ref().is_some_and(|name| name == first))?;
                self.kind(&field.ty, rest)
            });
        let kind = kinds.next()??;
        kinds.all(|other| other == Some(kind)).then_some(kind)
    }

    /// The type of `request.amount`, given the signature that declares `request`.
    fn kind_of_path(&self, sig: &syn::Signature, path: &str) -> Option<ParamKind> {
        let mut fields = path.split('.');
        let root = fields.next()?;
        let fields: Vec<&str> = fields.collect();
        let position = params_of(sig).iter().position(|param| param.name == root)?;
        match sig.inputs.iter().nth(position)? {
            syn::FnArg::Typed(typed) => self.kind(&typed.ty, &fields),
            syn::FnArg::Receiver(_) => None,
        }
    }
}

/// Result of looking a call up in the package.
enum Lookup {
    /// Exactly one function.
    Found(usize),
    /// A function in this package, but not clear which.
    Ambiguous,
    /// Not in this package.
    Missing,
}

impl Package<'_> {
    fn pick(&self, name: &str, matches: impl Fn(&Function<'_>) -> bool) -> Lookup {
        let Some(candidates) = self.by_name.get(name) else {
            return Lookup::Missing;
        };
        let mut found = candidates
            .iter()
            .filter(|index| matches(&self.functions[**index]));
        match (found.next(), found.next()) {
            (Some(index), None) => Lookup::Found(*index),
            (Some(_), Some(_)) => Lookup::Ambiguous,
            (None, _) => Lookup::Missing,
        }
    }

    /// Resolve `f(..)`, `module::f(..)`, `Self::f(..)` or `Type::f(..)`.
    fn resolve_path(&self, path: &syn::Path, from: &Function<'_>) -> Lookup {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let Some((name, prefix)) = segments.split_last() else {
            return Lookup::Missing;
        };
        let Some(qualifier) = prefix.last() else {
            return match self.pick(name, |f| f.owner.is_none() && f.file == from.file) {
                Lookup::Missing => self.pick(name, |f| f.owner.is_none()),
                found => found,
            };
        };
        if qualifier.starts_with(char::is_uppercase) {
            let owner = if qualifier == "Self" {
                from.owner.as_ref()
            } else {
                Some(qualifier)
            };
            return self.pick(name, |f| f.owner.is_some() && f.owner.as_ref() == owner);
        }
        if matches!(qualifier.as_str(), "self" | "super" | "crate") {
            return match self.pick(name, |f| f.owner.is_none() && f.file == from.file) {
                Lookup::Missing => self.pick(name, |f| f.owner.is_none()),
                found => found,
            };
        }
        match self.pick(name, |f| f.owner.is_none() && f.modules.contains(qualifier)) {
            // `crate::pool::submit` where `submit` is re-exported from a submodule.
            Lookup::Missing => {
                let local_module = self
                    .functions
                    .iter()
                    .any(|function| function.modules.contains(qualifier));
                if local_module || prefix[0] == "crate" {
                    self.pick(name, |f| f.owner.is_none())
                } else {
                    Lookup::Missing
                }
            }
            found => found,
        }
    }
}

/// One function activation.
struct Frame {
    function: usize,
    locals: HashMap<String, Value>,
    returned: Value,
    /// Nesting inside `if`, `match` and loops, where an assignment may not happen.
    conditional: usize,
}

struct Evaluator<'p, 'a> {
    package: &'p Package<'a>,
    frames: Vec<Frame>,
    flow: EntrypointFlow,
    steps: usize,
    nesting: usize,
    /// The comparison evaluated next turns a *matching* address away, so it does not
    /// vouch for the ones that pass: `if caller == admin { panic!() }`.
    rejects_match: bool,
    /// Final values of the `&mut` parameters of the function evaluated last.
    left_by_callee: Vec<Option<Value>>,
}

impl<'p, 'a> Evaluator<'p, 'a> {
    fn run(package: &'p Package<'a>, index: usize) -> EntrypointFlow {
        let function = &package.functions[index];
        let mut evaluator = Evaluator {
            package,
            frames: Vec::new(),
            flow: EntrypointFlow {
                contract: function.owner.clone().unwrap_or_default(),
                name: function.sig.ident.to_string(),
                ..EntrypointFlow::default()
            },
            steps: 0,
            nesting: 0,
            rejects_match: false,
            left_by_callee: Vec::new(),
        };
        let arguments = params_of(function.sig)
            .into_iter()
            .map(|param| match param.kind {
                ParamKind::Env => Value::handle(Handle::Env),
                _ => Value::of(Origin::Param(param.name)),
            })
            .collect();
        evaluator.enter(index, None, arguments);
        let mut flow = evaluator.flow;
        let is_kind = |path: &str, kind: ParamKind| {
            package.structs.kind_of_path(function.sig, path) == Some(kind)
        };
        flow.addresses = flow
            .writes
            .iter()
            .flat_map(|write| &write.key.params)
            .filter(|path| is_kind(path, ParamKind::Address))
            .cloned()
            .collect();
        flow.amounts = flow
            .writes
            .iter()
            .filter_map(|write| write.value.as_ref())
            .flat_map(Value::params)
            .filter(|path| is_kind(path, ParamKind::Integer(IntegerTy::I128)))
            .map(str::to_string)
            .collect();
        flow
    }

    /// Evaluate a function body with its parameters bound to `arguments`.
    fn enter(&mut self, index: usize, receiver: Option<Value>, arguments: Vec<Value>) -> Value {
        let recursive = self.frames.iter().any(|frame| frame.function == index);
        if recursive || self.frames.len() >= MAX_DEPTH {
            self.flow.truncated |= !recursive;
            return Value::of(Origin::Opaque);
        }
        let function = &self.package.functions[index];
        let mut locals = HashMap::new();
        if let Some(receiver) = receiver {
            locals.insert("self".to_string(), receiver);
        }
        let mut arguments = arguments.into_iter();
        let mut frame = Frame {
            function: index,
            locals: HashMap::new(),
            returned: Value::default(),
            conditional: 0,
        };
        for input in &function.sig.inputs {
            let syn::FnArg::Typed(typed) = input else {
                continue;
            };
            let mut value = arguments.next().unwrap_or_default();
            if classify_type(&typed.ty) == ParamKind::Env {
                value = Value::handle(Handle::Env);
            }
            bind(&typed.pat, &value, &mut locals);
        }
        frame.locals = locals;
        self.frames.push(frame);
        self.role_macros(function);
        let tail = self.block(&function.block.stmts);
        let frame = self.frames.pop().expect("the frame pushed above");
        self.left_by_callee = function
            .sig
            .inputs
            .iter()
            .filter_map(|input| match input {
                syn::FnArg::Typed(typed) => Some(typed),
                syn::FnArg::Receiver(_) => None,
            })
            .map(|typed| match (&*typed.ty, &*typed.pat) {
                (syn::Type::Reference(ty), Pat::Ident(name)) if ty.mutability.is_some() => {
                    frame.locals.get(&name.ident.to_string()).cloned()
                }
                _ => None,
            })
            .collect();
        let mut result = tail;
        result.absorb(&frame.returned);
        result
    }

    /// `#[only_owner]` and friends authorize *and* check the role.
    fn role_macros(&mut self, function: &Function<'a>) {
        for attr in function.attrs {
            let name = attr_name(attr);
            if !matches!(
                name.as_deref(),
                Some("only_owner" | "only_admin" | "only_role" | "only_any_role")
            ) {
                continue;
            }
            self.flow.signers.push(Signer {
                address: Value::of(Origin::Opaque),
                place: Place {
                    file: function.file,
                    span: SourceSpan::of(attr),
                },
                role_checked: true,
            });
        }
    }

    fn frame(&mut self) -> &mut Frame {
        self.frames.last_mut().expect("evaluation has a frame")
    }

    fn place(&self, span: SourceSpan) -> Place {
        let index = self.frames.last().map_or(0, |frame| frame.function);
        Place {
            file: self.package.functions[index].file,
            span,
        }
    }

    fn block(&mut self, stmts: &[Stmt]) -> Value {
        let mut tail = Value::default();
        for stmt in stmts {
            tail = Value::default();
            match stmt {
                Stmt::Local(local) => {
                    let Some(init) = &local.init else {
                        continue;
                    };
                    let value = self.eval(&init.expr);
                    if let Some((_, diverge)) = &init.diverge {
                        self.conditionally(diverge);
                    }
                    let frame = self.frame();
                    bind(&local.pat, &value, &mut frame.locals);
                }
                Stmt::Expr(expr, semicolon) => {
                    let value = self.eval(expr);
                    if semicolon.is_none() {
                        tail = value;
                    }
                }
                Stmt::Macro(stmt) => {
                    tail = self.macro_call(&stmt.mac);
                }
                Stmt::Item(_) => {}
            }
        }
        tail
    }

    fn conditionally(&mut self, expr: &Expr) -> Value {
        self.frame().conditional += 1;
        let value = self.eval(expr);
        self.frame().conditional -= 1;
        value
    }

    fn conditional_block(&mut self, block: &syn::Block) -> Value {
        self.frame().conditional += 1;
        let value = self.block(&block.stmts);
        self.frame().conditional -= 1;
        value
    }

    /// Record that a branch or assertion depends on `value`.
    fn guard(&mut self, value: &Value) {
        self.flow.guards.extend(value.ledger_keys().cloned());
        self.flow.opaque_guard |= value.comes_from(&Origin::Opaque);
    }

    fn condition(&mut self, expr: &Expr) {
        self.condition_requiring(expr, None);
    }

    /// Evaluate a condition that must be `required` for the call to go on, or `None`
    /// when both outcomes do.
    fn condition_requiring(&mut self, expr: &Expr, required: Option<bool>) {
        use syn::BinOp;
        if self.nesting > MAX_NESTING {
            self.flow.truncated = true;
            return;
        }
        self.nesting += 1;
        match expr {
            Expr::Paren(inner) => self.condition_requiring(&inner.expr, required),
            Expr::Group(inner) => self.condition_requiring(&inner.expr, required),
            Expr::Unary(inner) if matches!(inner.op, syn::UnOp::Not(_)) => {
                self.condition_requiring(&inner.expr, required.map(|value| !value));
            }
            Expr::Binary(binary) if matches!(binary.op, BinOp::And(_) | BinOp::Or(_)) => {
                self.condition_requiring(&binary.left, required);
                self.condition_requiring(&binary.right, required);
            }
            _ => {
                self.rejects_match = match expr {
                    Expr::Binary(binary) => match binary.op {
                        BinOp::Eq(_) => required == Some(false),
                        BinOp::Ne(_) => required == Some(true),
                        _ => false,
                    },
                    Expr::MethodCall(call) => match call.method.to_string().as_str() {
                        "eq" | "contains" | "contains_key" => required == Some(false),
                        "ne" => required == Some(true),
                        _ => false,
                    },
                    _ => false,
                };
                let value = self.eval(expr);
                self.guard(&value);
            }
        }
        self.nesting -= 1;
    }

    fn eval(&mut self, expr: &Expr) -> Value {
        self.steps += 1;
        if self.steps > MAX_STEPS || self.nesting > MAX_NESTING {
            self.flow.truncated = true;
            return Value::of(Origin::Opaque);
        }
        self.nesting += 1;
        let value = self.eval_inner(expr);
        self.nesting -= 1;
        value
    }

    fn eval_inner(&mut self, expr: &Expr) -> Value {
        match expr {
            Expr::Path(path) => self.path(&path.path),
            Expr::Lit(lit) => Value::of(Origin::Constant(canonical(lit))),
            Expr::Reference(inner) => self.eval(&inner.expr),
            Expr::Paren(inner) => self.eval(&inner.expr),
            Expr::Group(inner) => self.eval(&inner.expr),
            Expr::Cast(inner) => self.eval(&inner.expr),
            Expr::Unary(inner) => self.eval(&inner.expr),
            Expr::Try(inner) => self.eval(&inner.expr),
            Expr::Field(field) => self.field(field),
            Expr::Index(index) => {
                self.eval(&index.index);
                self.eval(&index.expr)
            }
            Expr::Binary(binary) => self.binary(binary),
            Expr::Assign(assign) => {
                let value = self.eval(&assign.right);
                self.assign(&assign.left, value);
                Value::default()
            }
            Expr::MethodCall(call) => self.method(call),
            Expr::Call(call) => self.call(call),
            Expr::Macro(expr) => self.macro_call(&expr.mac),
            Expr::Let(expr) => {
                let value = self.eval(&expr.expr);
                self.guard(&value);
                let frame = self.frame();
                bind(&expr.pat, &value, &mut frame.locals);
                value
            }
            Expr::If(expr) => {
                let otherwise = expr.else_branch.as_ref().map(|(_, other)| &**other);
                let required = match (
                    rejects(&expr.then_branch),
                    otherwise.is_some_and(
                        |other| matches!(other, Expr::Block(other) if rejects(&other.block)),
                    ),
                ) {
                    (true, false) => Some(false),
                    (false, true) => Some(true),
                    _ => None,
                };
                self.condition_requiring(&expr.cond, required);
                let mut value = self.conditional_block(&expr.then_branch);
                if let Some((_, otherwise)) = &expr.else_branch {
                    value.absorb(&self.conditionally(otherwise));
                }
                value
            }
            Expr::Match(expr) => {
                let scrutinee = self.eval(&expr.expr);
                self.guard(&scrutinee);
                let mut value = Value::default();
                for arm in &expr.arms {
                    let frame = self.frame();
                    bind(&arm.pat, &scrutinee, &mut frame.locals);
                    if let Pat::Guard(guarded) = &arm.pat {
                        self.condition(&guarded.guard);
                    }
                    value.absorb(&self.conditionally(&arm.body));
                }
                value
            }
            Expr::Block(expr) => self.block(&expr.block.stmts),
            Expr::Unsafe(expr) => self.block(&expr.block.stmts),
            Expr::ForLoop(expr) => {
                let items = self.eval(&expr.expr);
                let frame = self.frame();
                bind(&expr.pat, &items, &mut frame.locals);
                self.conditional_block(&expr.body);
                Value::default()
            }
            Expr::While(expr) => {
                self.condition(&expr.cond);
                self.conditional_block(&expr.body);
                Value::default()
            }
            Expr::Loop(expr) => self.conditional_block(&expr.body),
            Expr::Return(expr) => {
                if let Some(inner) = &expr.expr {
                    let value = self.eval(inner);
                    self.frame().returned.absorb(&value);
                }
                Value::default()
            }
            Expr::Closure(closure) => {
                let frame = self.frame();
                for input in &closure.inputs {
                    bind(input, &Value::default(), &mut frame.locals);
                }
                self.conditionally(&closure.body)
            }
            Expr::Struct(expr) => {
                let mut value = Value {
                    constructor: last_segment(&expr.path).map(ToString::to_string),
                    ..Value::default()
                };
                let mut names = Vec::new();
                for field in &expr.fields {
                    let inner = self.eval(&field.expr);
                    if inner.params().next().is_some() {
                        if let syn::Member::Named(name) = &field.member {
                            value.fields.insert(name.to_string());
                        }
                    }
                    value.absorb(&inner);
                    value.items.push(inner);
                    names.push(match &field.member {
                        syn::Member::Named(name) => name.to_string(),
                        syn::Member::Unnamed(index) => index.index.to_string(),
                    });
                }
                if let Some(rest) = &expr.rest {
                    value.absorb(&self.eval(rest));
                }
                value.item_names = names;
                value
            }
            Expr::Tuple(tuple) => self.sequence(tuple.elems.iter()),
            Expr::Array(array) => self.sequence(array.elems.iter()),
            Expr::Range(range) => {
                let ends = [range.start.as_deref(), range.end.as_deref()];
                let values: Vec<Value> = ends
                    .into_iter()
                    .flatten()
                    .map(|end| self.eval(end))
                    .collect();
                Value::join(&values)
            }
            _ => Value::default(),
        }
    }

    fn sequence<'e>(&mut self, items: impl Iterator<Item = &'e Expr>) -> Value {
        let items: Vec<Value> = items.map(|item| self.eval(item)).collect();
        let mut value = Value::join(&items);
        value.items = items;
        value
    }

    fn path(&mut self, path: &syn::Path) -> Value {
        if let Some(ident) = path.get_ident() {
            if let Some(value) = self.frame().locals.get(&ident.to_string()) {
                return value.clone();
            }
        }
        Value::of(Origin::Constant(canonical(path)))
    }

    fn field(&mut self, field: &syn::ExprField) -> Value {
        let value = self.eval(&field.base);
        if let syn::Member::Unnamed(index) = &field.member {
            if let Some(item) = value.items.get(index.index as usize) {
                return item.clone();
            }
        }
        // `request.user` and `request.to` are different inputs.
        match &field.member {
            syn::Member::Named(name) => value.field(&name.to_string()),
            syn::Member::Unnamed(_) => {
                let mut whole = value;
                whole.forget_items();
                whole
            }
        }
    }

    fn assign(&mut self, target: &Expr, value: Value) {
        match unwrap_refs(target) {
            Expr::Unary(inner) => self.assign(&inner.expr, value),
            Expr::Path(path) => {
                let Some(name) = path.path.get_ident().map(ToString::to_string) else {
                    return;
                };
                let frame = self.frame();
                let conditional = frame.conditional > 0;
                let slot = frame.locals.entry(name).or_default();
                if conditional {
                    slot.absorb(&value);
                    slot.forget_items();
                } else {
                    *slot = value;
                }
            }
            // Writing one field changes part of the struct.
            Expr::Field(field) => {
                let mut changed = value;
                if changed.params().next().is_some() {
                    if let syn::Member::Named(name) = &field.member {
                        changed.fields.insert(name.to_string());
                    }
                }
                let mut base = &*field.base;
                while let Expr::Field(outer) = unwrap_refs(base) {
                    base = &outer.base;
                }
                if let Expr::Path(path) = unwrap_refs(base) {
                    if let Some(name) = path.path.get_ident() {
                        let frame = self.frame();
                        let slot = frame.locals.entry(name.to_string()).or_default();
                        slot.absorb(&changed);
                        slot.forget_items();
                    }
                }
            }
            _ => {}
        }
    }

    fn binary(&mut self, node: &syn::ExprBinary) -> Value {
        use syn::BinOp;
        let rejects_match = std::mem::take(&mut self.rejects_match);
        let left = self.eval(&node.left);
        let right = self.eval(&node.right);
        match node.op {
            BinOp::Eq(_) | BinOp::Ne(_) => {
                self.compared(&left, &right, rejects_match);
            }
            BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_) => {
                self.bounded(&left, &right);
                self.bounded(&right, &left);
            }
            BinOp::Add(_) => return adjusted(&left, &right, false),
            BinOp::Sub(_) => return adjusted(&left, &right, true),
            BinOp::AddAssign(_) | BinOp::SubAssign(_) => {
                let subtract = matches!(node.op, BinOp::SubAssign(_));
                let value = adjusted(&left, &right, subtract);
                self.assign(&node.left, value);
                return Value::default();
            }
            _ => {}
        }
        let mut value = Value::join([&left, &right]);
        value.forget_items();
        value
    }

    /// `left == right`: an address the caller chose is vetted by comparing it
    /// with something the caller did not choose, unless a match is turned away.
    fn compared(&mut self, left: &Value, right: &Value, rejects_match: bool) {
        for (value, against) in [(left, right), (right, left)] {
            let independent = against
                .origins
                .iter()
                .any(|origin| !matches!(origin, Origin::Param(_)));
            if independent {
                let known = if rejects_match {
                    &mut self.flow.turned_away
                } else {
                    &mut self.flow.vetted
                };
                known.extend(value.params().map(str::to_string));
            }
        }
    }

    /// `amount` compared with `bound`: a literal, a constant or a stored minimum
    /// is a sign check; a balance or a maximum is not.
    fn bounded(&mut self, amount: &Value, bound: &Value) {
        if amount.ledger_keys().next().is_some() || bound.origins.is_empty() {
            return;
        }
        let lower = bound.origins.iter().all(|origin| match origin {
            Origin::Constant(text) => {
                !name_has_word(text, &["max", "maximum", "limit", "cap", "ceiling"])
            }
            Origin::Storage(key) => key.has_word(&["min", "minimum", "floor"]),
            Origin::Opaque => true,
            Origin::Param(_) | Origin::CurrentContract => false,
        });
        if lower {
            self.flow
                .sign_checked
                .extend(amount.params().map(str::to_string));
        }
    }

    /// Hand values to code this pass cannot see: assume it checks them.
    fn escape(&mut self, values: &[Value]) {
        for value in values {
            for param in value.params() {
                self.flow.vetted.insert(param.to_string());
                self.flow.sign_checked.insert(param.to_string());
            }
        }
    }

    fn call(&mut self, node: &syn::ExprCall) -> Value {
        let arguments: Vec<Value> = node.args.iter().map(|arg| self.eval(arg)).collect();
        let Expr::Path(path) = &*node.func else {
            self.eval(&node.func);
            return Value::join(&arguments);
        };
        let path = &path.path;
        let name = last_segment(path)
            .map(ToString::to_string)
            .unwrap_or_default();
        let qualifier = path
            .segments
            .iter()
            .rev()
            .nth(1)
            .map(|segment| segment.ident.to_string())
            .unwrap_or_default();
        if name == "new" && qualifier.ends_with("Client") {
            return Value {
                handle: Handle::Client,
                ..Value::default()
            };
        }
        let current = self.frames.last().map_or(0, |frame| frame.function);
        match self
            .package
            .resolve_path(path, &self.package.functions[current])
        {
            Lookup::Found(index) => {
                let mut arguments = arguments;
                let has_receiver = self.package.functions[index].sig.receiver().is_some();
                let receiver = (has_receiver && !arguments.is_empty()).then(|| arguments.remove(0));
                self.left_by_callee.clear();
                let result = self.enter(index, receiver, arguments);
                // `debit(&mut balances, ..)` changes the caller's `balances`.
                let changed = std::mem::take(&mut self.left_by_callee);
                let passed = node.args.iter().skip(usize::from(has_receiver));
                for (argument, value) in passed.zip(changed) {
                    if let Some(value) = value {
                        self.assign(argument, value);
                    }
                }
                return result;
            }
            Lookup::Ambiguous => {
                self.escape(&arguments);
                return Value::of(Origin::Opaque);
            }
            Lookup::Missing => {}
        }
        if name_has_word(&name, &["verify"]) {
            self.flow.verifies_proof = true;
            // `Distributor::verify(e, claim, proof)`: the caller cannot make up `claim`.
            self.escape(&arguments);
        }
        if let ("Some" | "Ok" | "Err", [inner]) = (name.as_str(), arguments.as_slice()) {
            return inner.clone();
        }
        // `DataKey::Balance(id)`: a constructor carries its arguments.
        if name.starts_with(char::is_uppercase) {
            let mut value = Value::join(&arguments);
            value.items = arguments;
            value.constructor = Some(name);
            return value;
        }
        // Conversions and SDK constructors: `Vec::from_array`, `u128::try_from`.
        if qualifier.starts_with(char::is_uppercase) || is_primitive(&qualifier) {
            let mut value = Value::join(&arguments);
            if name == "try_from" && qualifier.starts_with('u') {
                self.flow
                    .sign_checked
                    .extend(value.params().map(str::to_string));
            }
            if value.origins.is_empty() {
                value = Value::of(Origin::Constant(canonical(path)));
            }
            return value;
        }
        self.escape(&arguments);
        let mut value = Value::join(&arguments);
        value.origins.insert(Origin::Opaque);
        value
    }

    fn method(&mut self, node: &syn::ExprMethodCall) -> Value {
        let rejects_match = std::mem::take(&mut self.rejects_match);
        let method = node.method.to_string();
        let receiver = self.eval(&node.receiver);

        // Ledger access. The key is read from syntax, so it goes first.
        if receiver.handle == Handle::Storage {
            return self.storage(node, &method, receiver);
        }

        let arguments: Vec<Value> = node.args.iter().map(|arg| self.eval(arg)).collect();
        let place = self.place(SourceSpan::of(node));

        if method == "require_auth" || method == "require_auth_for_args" {
            let address = if receiver.handle == Handle::Env {
                arguments.first().cloned().unwrap_or_default()
            } else {
                receiver
            };
            self.flow.signers.push(Signer {
                address,
                place,
                role_checked: false,
            });
            return Value::default();
        }

        // An address handed to a new contract is that contract's admin or owner; it
        // claims nothing about this one.
        if ["deploy", "register", "create_contract"]
            .iter()
            .any(|prefix| method.starts_with(prefix))
        {
            self.escape(&arguments);
        }

        if receiver.handle == Handle::Env {
            return match method.as_str() {
                "storage" => Value::handle(Handle::Storage),
                "current_contract_address" => Value::of(Origin::CurrentContract),
                "clone" => receiver,
                "crypto" | "crypto_hazmat" | "prng" => {
                    self.flow.verifies_proof |= method != "prng";
                    Value::of(Origin::Opaque)
                }
                "invoke_contract" | "try_invoke_contract" => {
                    let target = node.args.get(1).map(canonical).unwrap_or_default();
                    let items = arguments
                        .get(2)
                        .map(|args| args.items.clone())
                        .unwrap_or_default();
                    match ["transfer_from", "transfer", "burn_from", "burn", "approve"]
                        .into_iter()
                        .find(|name| target.contains(&format!("\"{name}\"")))
                    {
                        // `vec![&env, from, to, amount]`
                        Some(name) => self.token_move(name, items.get(1..).unwrap_or(&[]), place),
                        None => self.escape(&arguments),
                    }
                    Value::of(Origin::Opaque)
                }
                _ => Value::handle(Handle::None),
            };
        }

        if receiver.handle == Handle::Client {
            let plain = method.strip_prefix("try_").unwrap_or(&method);
            self.flow.verifies_proof |= name_has_word(plain, &["verify"]);
            match plain {
                "transfer" | "transfer_from" | "burn" | "burn_from" | "approve" | "mint" => {
                    self.token_move(plain, &arguments, place);
                }
                "balance" | "decimals" | "allowance" | "clone" => {}
                _ => self.escape(&arguments),
            }
            if plain == "clone" {
                return receiver;
            }
            return Value::of(Origin::Opaque);
        }

        match method.as_str() {
            "update_current_contract" | "update_current_contract_wasm" => {
                self.flow.upgrades.push(place);
                return Value::default();
            }
            "contains" | "contains_key" | "eq" | "ne" => {
                for argument in &arguments {
                    self.compared(argument, &receiver, rejects_match);
                }
            }
            "is_negative" | "is_positive" | "signum" | "abs" | "checked_abs" | "unsigned_abs"
            | "max" | "clamp" => {
                self.flow
                    .sign_checked
                    .extend(receiver.params().map(str::to_string));
            }
            "checked_add" | "saturating_add" | "wrapping_add" | "add" => {
                if let [amount] = arguments.as_slice() {
                    return adjusted(&receiver, amount, false);
                }
            }
            "checked_sub" | "saturating_sub" | "wrapping_sub" | "sub" => {
                if let [amount] = arguments.as_slice() {
                    return adjusted(&receiver, amount, true);
                }
            }
            "is_some" | "is_none" | "clone" | "len" | "unwrap" | "expect" => {}
            _ => match self.package.pick(&method, |f| f.sig.receiver().is_some()) {
                Lookup::Found(index) => {
                    return self.enter(index, Some(receiver), arguments);
                }
                Lookup::Ambiguous => self.escape(&arguments),
                Lookup::Missing => {}
            },
        }

        // `balances.get(id)` on a `Map` loaded from the ledger reads one entry of it.
        let entry = self.map_entry(&method, &receiver, &arguments);

        // Everything else passes its inputs through: `.unwrap_or(0)`, `.into_val(..)`,
        // `.iter()`, `.get(i)`.
        let mut value = receiver;
        for argument in &arguments {
            // A default does not change where the value normally comes from.
            if !matches!(method.as_str(), "unwrap_or" | "expect" | "ok_or") {
                value.absorb(argument);
            }
        }
        if let Some(change) = entry {
            value.record(change);
        } else if method == "get" {
            value.changes.clear();
        }
        // `list.push_back(x)` changes `list`.
        if matches!(
            method.as_str(),
            "push_back" | "push_front" | "set" | "insert" | "append" | "remove"
        ) {
            self.assign(&node.receiver, value.clone());
        }
        value
    }

    /// Note which entry of a stored map is read, and return the change if it is written.
    fn map_entry(&mut self, method: &str, map: &Value, arguments: &[Value]) -> Option<MapChange> {
        let (key, value) = match (method, arguments) {
            ("get" | "get_unchecked" | "try_get" | "contains_key", [key]) => (key, None),
            ("set", [key, value]) => (key, Some(value)),
            ("remove", [key]) => (key, None),
            _ => return None,
        };
        let mut params = Vec::new();
        collect_params(key, &mut params);
        if map.ledger_keys().next().is_none() || params.is_empty() {
            return None;
        }
        if matches!(method, "set" | "remove") {
            return Some(MapChange {
                params,
                value: value.cloned().map(Value::detached),
            });
        }
        for stored in map.ledger_keys() {
            let mut entry = stored.clone();
            entry.params.extend(params.iter().cloned());
            self.flow.reads.insert(entry);
        }
        None
    }

    /// Record a ledger write, and one more for each map entry it changes.
    fn write(&mut self, key: LedgerKey, value: Option<Value>, place: Place) {
        let changes = value
            .as_ref()
            .map(|value| value.changes.clone())
            .unwrap_or_default();
        self.flow.writes.push(LedgerWrite {
            key: key.clone(),
            value,
            place,
        });
        for change in changes {
            let mut entry = key.clone();
            entry.params.extend(change.params);
            self.flow.writes.push(LedgerWrite {
                key: entry,
                value: change.value,
                place,
            });
        }
    }

    fn storage(&mut self, node: &syn::ExprMethodCall, method: &str, receiver: Value) -> Value {
        let key = node.args.first().map(|arg| self.key(arg));
        let place = self.place(SourceSpan::of(node));
        match (method, key) {
            ("instance" | "persistent" | "temporary" | "clone", _) => receiver,
            ("get" | "has" | "get_ttl", Some(key)) => {
                self.flow.reads.insert(key.clone());
                Value::of(Origin::Storage(key))
            }
            ("set", Some(key)) => {
                let value = node.args.get(1).map(|arg| self.eval(arg));
                self.write(key, Some(value.unwrap_or_default()), place);
                Value::default()
            }
            ("remove", Some(key)) => {
                self.write(key, None, place);
                Value::default()
            }
            ("update" | "try_update", Some(key)) => {
                self.flow.reads.insert(key.clone());
                let mut value = node
                    .args
                    .get(1)
                    .map(|arg| self.eval(arg))
                    .unwrap_or_default();
                value.origins.insert(Origin::Storage(key.clone()));
                self.write(key, Some(value.clone()), place);
                value
            }
            _ => Value::default(),
        }
    }

    /// Reduce a key expression to its name and the parameters it is built from.
    fn key(&mut self, expr: &Expr) -> LedgerKey {
        let value = self.eval(expr);
        let mut params: Vec<String> = Vec::new();
        collect_params(&value, &mut params);
        let constant = value.origins.iter().find_map(|origin| match origin {
            Origin::Constant(text) => Some(constant_name(text)),
            _ => None,
        });
        let name = value
            .constructor
            .or(constant)
            .unwrap_or_else(|| canonical(unwrap_refs(expr)));
        LedgerKey { name, params }
    }

    fn token_move(&mut self, method: &str, arguments: &[Value], place: Place) {
        // SEP-41 tokens reject negative amounts, so an amount that reaches one is
        // checked for this whole call: the host reverts everything otherwise.
        if let Some(amount) = arguments.last().filter(|_| method != "approve") {
            self.flow
                .sign_checked
                .extend(amount.params().map(str::to_string));
        }
        let argument = |index: usize| arguments.get(index).cloned();
        let (spender, from, to) = match method {
            "transfer" | "approve" => (None, argument(0), argument(1)),
            "transfer_from" => (argument(0), argument(1), argument(2)),
            "burn" => (None, argument(0), None),
            "burn_from" => (argument(0), argument(1), None),
            _ => (None, None, argument(0)),
        };
        self.flow.moves.push(TokenMove {
            method: method.to_string(),
            spender,
            from,
            to,
            place,
        });
    }

    fn macro_call(&mut self, node: &syn::Macro) -> Value {
        let name = last_segment(&node.path)
            .map(ToString::to_string)
            .unwrap_or_default();
        if name == "symbol_short" {
            return Value::of(Origin::Constant(canonical(&node.tokens)));
        }
        let Ok(arguments) =
            node.parse_body_with(Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        else {
            return Value::default();
        };
        match name.as_str() {
            "vec" | "map" | "bytes" => self.sequence(arguments.iter()),
            "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne" => {
                let values: Vec<Value> = arguments.iter().map(|arg| self.eval(arg)).collect();
                if let [left, right, ..] = values.as_slice() {
                    self.compared(left, right, name.ends_with("_ne"));
                    self.guard(left);
                    self.guard(right);
                }
                Value::default()
            }
            "assert" | "debug_assert" | "require" | "ensure" | "assert_with_error" => {
                // `assert_with_error!(&env, condition, error)`
                for argument in &arguments {
                    self.condition_requiring(argument, Some(true));
                }
                Value::default()
            }
            _ => {
                for argument in &arguments {
                    self.eval(argument);
                }
                Value::default()
            }
        }
    }
}

/// Whether a block ends by failing the call: a panic or an `Err`.
fn rejects(block: &syn::Block) -> bool {
    let fails = |mac: &syn::Macro| {
        last_segment(&mac.path).is_some_and(|name| {
            ["panic", "panic_with_error", "unreachable"]
                .iter()
                .any(|known| name == known)
        })
    };
    let is_error = |expr: &Expr| match expr {
        Expr::Call(call) => {
            matches!(&*call.func, Expr::Path(path) if path.path.is_ident("Err"))
        }
        _ => false,
    };
    match block.stmts.last() {
        Some(Stmt::Macro(stmt)) => fails(&stmt.mac),
        Some(Stmt::Expr(expr, semicolon)) => match expr {
            Expr::Macro(expr) => fails(&expr.mac),
            Expr::Return(expr) => expr.expr.as_deref().is_some_and(is_error),
            Expr::MethodCall(call) => call.method == "panic_with_error",
            other => semicolon.is_none() && is_error(other),
        },
        _ => false,
    }
}

/// Parameters of a value in argument order, looking through nested constructors:
/// `Allowance(AllowanceKey { from, spender })` is `[from, spender]`.
fn collect_params(value: &Value, out: &mut Vec<String>) {
    for item in &value.items {
        collect_params(item, out);
    }
    for param in value.params() {
        if !out.iter().any(|known| known == param) {
            out.push(param.to_string());
        }
    }
}

/// `left + right` or `left - right`, noting when a ledger entry is adjusted.
fn adjusted(left: &Value, right: &Value, subtract: bool) -> Value {
    let mut value = Value::join([left, right]);
    let from_ledger = |value: &Value| value.ledger_keys().next().is_some();
    if subtract {
        value.decreased |= from_ledger(left);
    } else {
        value.increased |= from_ledger(left) || from_ledger(right);
    }
    value
}

/// Bind every name in a pattern.
fn bind(pat: &Pat, value: &Value, locals: &mut HashMap<String, Value>) {
    match pat {
        Pat::Ident(ident) => {
            locals.insert(ident.ident.to_string(), value.clone());
        }
        Pat::Type(typed) => bind(&typed.pat, value, locals),
        Pat::Reference(inner) => bind(&inner.pat, value, locals),
        Pat::Paren(inner) => bind(&inner.pat, value, locals),
        Pat::Guard(guarded) => bind(&guarded.pat, value, locals),
        Pat::Tuple(tuple) => {
            for (index, element) in tuple.elems.iter().enumerate() {
                bind(element, value.items.get(index).unwrap_or(value), locals);
            }
        }
        Pat::TupleStruct(tuple) => {
            for element in &tuple.elems {
                bind(element, value, locals);
            }
        }
        Pat::Struct(item) => {
            for field in &item.fields {
                let part = match &field.member {
                    syn::Member::Named(name) => value.field(&name.to_string()),
                    syn::Member::Unnamed(_) => value.clone(),
                };
                bind(&field.pat, &part, locals);
            }
        }
        Pat::Or(or) => {
            for case in &or.cases {
                bind(case, value, locals);
            }
        }
        _ => {}
    }
}

/// `DataKey::Admin` is `Admin`; `"admin"` is `admin`.
fn constant_name(text: &str) -> String {
    text.rsplit("::")
        .next()
        .unwrap_or(text)
        .trim_matches('"')
        .to_string()
}

fn is_primitive(name: &str) -> bool {
    crate::syntax::paths::integer_type_of_name(name).is_some()
}
