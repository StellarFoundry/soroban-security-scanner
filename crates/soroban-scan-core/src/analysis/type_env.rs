//! An immutable, span-aware type environment for rules.
//!
//! Type information is collected by the parser but was previously only visible
//! to the parser itself. This module records the syntactically visible type of
//! items, function parameters, and locals, keyed by the item name and the span
//! of its declaration.
//!
//! Locals with an explicit type annotation keep that type. Unannotated `let`
//! bindings are inferred conservatively from literals, constructors, and
//! local function return types, and every entry records its [`TypeSource`]. When
//! inference is ambiguous (for example an unsuffixed integer literal, a call to
//! an unknown helper, or conflicting definitions), the entry is
//! [`TypeInfo::Unknown`] rather than a guess. Every lookup for a missing item or
//! an out-of-scope span returns [`TypeInfo::Unknown`] instead of panicking.
//!
//! Environments are built once per source file and shared read-only through the
//! [`AnalysisContext`](crate::context::AnalysisContext), so rule execution can
//! never mutate them.

use std::collections::{BTreeMap, BTreeSet};

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use crate::source::ParsedSource;

/// A 1-based source position used as the span part of a type key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpanKey {
    /// 1-based line.
    pub line: usize,
    /// 1-based column.
    pub column: usize,
}

impl SpanKey {
    /// Creates a span key.
    pub fn new(line: usize, column: usize) -> Self {
        SpanKey { line, column }
    }

    /// Returns the 1-based start position of a spanned node.
    pub fn start_of<T: Spanned>(node: &T) -> Self {
        let start = node.span().start();
        SpanKey::new(start.line, start.column + 1)
    }
}

/// The type information known for one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeInfo {
    /// A type whose text is visible in the source.
    Known(String),
    /// No type was written for the item, or it cannot be determined locally.
    Unknown,
}

impl TypeInfo {
    /// Creates a known type entry.
    pub fn known(name: impl Into<String>) -> Self {
        TypeInfo::Known(name.into())
    }

    /// Whether this entry carries a visible type name.
    pub fn is_known(&self) -> bool {
        matches!(self, TypeInfo::Known(_))
    }

    /// The visible type name, if any.
    pub fn name(&self) -> Option<&str> {
        match self {
            TypeInfo::Known(name) => Some(name),
            TypeInfo::Unknown => None,
        }
    }
}

/// One field of a struct-like enum variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumField {
    /// The field name.
    pub name: String,
    /// The written type of the field.
    pub ty: TypeInfo,
}

/// The payload shape of an enum variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VariantKind {
    /// A unit variant such as `Ping`.
    Unit,
    /// A tuple variant such as `Transfer(Address, i128)`.
    Tuple(Vec<TypeInfo>),
    /// A struct variant such as `SetLimit { admin: Address }`.
    Struct(Vec<EnumField>),
}

impl VariantKind {
    /// Whether this variant carries no payload.
    pub fn is_unit(&self) -> bool {
        matches!(self, VariantKind::Unit)
    }
}

/// One recorded enum variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumVariant {
    /// The variant name.
    pub name: String,
    /// The types carried by the variant.
    pub kind: VariantKind,
    /// The 1-based start position of the variant declaration.
    pub span: SpanKey,
}

/// One enum declaration collected from the source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumInfo {
    /// The enum name.
    pub name: String,
    /// The 1-based start position of the enum declaration.
    pub span: SpanKey,
    /// The variants in declaration order.
    pub variants: Vec<EnumVariant>,
}

impl EnumInfo {
    /// Finds a variant by name.
    pub fn variant(&self, name: &str) -> Option<&EnumVariant> {
        self.variants.iter().find(|variant| variant.name == name)
    }
}

/// A name introduced by a match arm pattern and the type it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternBinding {
    /// The bound name.
    pub name: String,
    /// The 1-based start position of the binding pattern.
    pub span: SpanKey,
    /// The resolved payload type, or [`TypeInfo::Unknown`].
    pub ty: TypeInfo,
}

/// How a match arm pattern was resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmPattern {
    /// A pattern linked to a variant of a file-local enum.
    Variant {
        /// The resolved enum name.
        enum_name: String,
        /// The resolved variant name.
        variant: String,
    },
    /// A wildcard pattern (`_`).
    Wildcard,
    /// A pattern that could not be tied to a known enum variant.
    Unknown,
}

/// Recorded facts for one match arm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchArm {
    /// The 1-based start position of the arm pattern.
    pub span: SpanKey,
    /// The scrutinee type when it is syntactically visible, else unknown.
    pub scrutinee: TypeInfo,
    /// The resolved pattern classification.
    pub pattern: ArmPattern,
    /// Bindings introduced by the pattern, with resolved or unknown types.
    pub bindings: Vec<PatternBinding>,
}

impl MatchArm {
    /// The resolved enum name, when the pattern links to a variant.
    pub fn enum_name(&self) -> Option<&str> {
        match &self.pattern {
            ArmPattern::Variant { enum_name, .. } => Some(enum_name),
            _ => None,
        }
    }

    /// The resolved variant name, when the pattern links to a variant.
    pub fn variant(&self) -> Option<&str> {
        match &self.pattern {
            ArmPattern::Variant { variant, .. } => Some(variant),
            _ => None,
        }
    }

    /// Finds a binding by name.
    pub fn binding(&self, name: &str) -> Option<&PatternBinding> {
        self.bindings.iter().find(|binding| binding.name == name)
    }
}

/// Where a recorded type came from.
///
/// Explicit annotations and inferred types are kept distinct so callers can
/// tell a type the source wrote from one the local inference pass derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeSource {
    /// Written in the source (parameter, local annotation, item, or cast).
    Annotation,
    /// Inferred from a literal with a visible type (`true`, `1u64`, `"x"`).
    Literal,
    /// Inferred from a constructor or struct/enum literal.
    Constructor,
    /// Inferred from the declared return type of a local function.
    FunctionReturn,
    /// Copied from another visible binding.
    Binding,
    /// No type is known.
    Unknown,
}

/// One declaration in the type environment.
///
/// `scope_end_line` is the last line on which the declaration is in scope. A
/// function parameter is in scope for the whole function body; a local is in
/// scope until the end of its enclosing block. Global items use
/// `usize::MAX`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeEntry {
    /// The declared item name.
    pub item: String,
    /// The 1-based start position of the declaration.
    pub span: SpanKey,
    /// The last 1-based line on which the declaration is visible.
    pub scope_end_line: usize,
    /// The type information recorded for the declaration.
    pub info: TypeInfo,
    /// How the recorded type was obtained.
    pub source: TypeSource,
}

/// An immutable map from `(item, span)` to [`TypeInfo`].
///
/// Declarations that share a name are kept separately. [`TypeEnvironment::lookup`]
/// resolves the innermost declaration visible at the queried span, so a shadowed
/// local is never confused with an earlier one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TypeEnvironment {
    entries: BTreeMap<(String, SpanKey), TypeEntry>,
    enums: BTreeMap<(String, SpanKey), EnumInfo>,
    arms: BTreeMap<SpanKey, MatchArm>,
}

impl TypeEnvironment {
    /// Creates an empty environment.
    pub fn new() -> Self {
        TypeEnvironment::default()
    }

    /// Builds an environment from a parsed source file.
    ///
    /// Sources without a syntax tree produce an empty environment.
    pub fn from_source(source: &ParsedSource) -> Self {
        match &source.syntax {
            Some(file) => TypeEnvironment::from_file(file),
            None => TypeEnvironment::new(),
        }
    }

    /// Builds an environment from a syntax tree.
    pub fn from_file(file: &syn::File) -> Self {
        let mut environment = TypeEnvironment::new();
        collect_item_types(&file.items, &mut environment);
        let mut types = SourceTypes::default();
        collect_source_types(&file.items, &mut types);
        let mut visitor = TypeVisitor {
            environment: &mut environment,
            types: &types,
            scopes: Vec::new(),
        };
        visitor.visit_file(file);
        environment
    }

    /// Inserts an entry, replacing an entry with the same item and span.
    pub fn insert(&mut self, entry: TypeEntry) {
        self.entries.insert((entry.item.clone(), entry.span), entry);
    }

    fn insert_enum(&mut self, info: EnumInfo) {
        self.enums.insert((info.name.clone(), info.span), info);
    }

    fn insert_match_arm(&mut self, arm: MatchArm) {
        self.arms.insert(arm.span, arm);
    }

    /// Iterates over entries in deterministic `(item, span)` order.
    pub fn entries(&self) -> impl Iterator<Item = &TypeEntry> {
        self.entries.values()
    }

    /// Iterates over enum declarations in deterministic `(name, span)` order.
    pub fn enums(&self) -> impl Iterator<Item = &EnumInfo> {
        self.enums.values()
    }

    /// Returns the enum declaration named `name`.
    ///
    /// When the same name is declared more than once in the file the lookup is
    /// ambiguous and returns `None` instead of choosing one declaration.
    pub fn enum_info(&self, name: &str) -> Option<&EnumInfo> {
        let mut matches = self.enums.values().filter(|info| info.name == name);
        let first = matches.next()?;
        if matches.next().is_some() {
            None
        } else {
            Some(first)
        }
    }

    /// Returns the variants of the uniquely named enum `name`.
    pub fn enum_variants(&self, name: &str) -> Option<&[EnumVariant]> {
        self.enum_info(name).map(|info| info.variants.as_slice())
    }

    /// Iterates over match arms in deterministic source-position order.
    pub fn match_arms(&self) -> impl Iterator<Item = &MatchArm> {
        self.arms.values()
    }

    /// Returns the match arm whose pattern starts at `(line, column)`.
    pub fn match_arm_at(&self, line: usize, column: usize) -> Option<&MatchArm> {
        self.arms.get(&SpanKey::new(line, column))
    }

    /// Returns the exact entry for an item declared at `span`, if present.
    pub fn get(&self, item: &str, span: SpanKey) -> Option<&TypeInfo> {
        self.entries
            .get(&(item.to_string(), span))
            .map(|entry| &entry.info)
    }

    /// Looks up the visible entry for `item` at `span`.
    ///
    /// The innermost declaration that starts at or before `span` and whose scope
    /// contains the queried line wins.
    pub fn lookup_entry(&self, item: &str, span: SpanKey) -> Option<&TypeEntry> {
        let mut best: Option<&TypeEntry> = None;
        for entry in self.entries.values() {
            if entry.item != item {
                continue;
            }
            if entry.span > span || entry.scope_end_line < span.line {
                continue;
            }
            if best.is_none_or(|current| entry.span >= current.span) {
                best = Some(entry);
            }
        }
        best
    }

    /// Looks up the type of `item` visible at `span`.
    ///
    /// The innermost declaration that starts at or before `span` and whose scope
    /// contains the queried line wins. Missing items, out-of-scope declarations,
    /// and declarations whose type is unknown all return [`TypeInfo::Unknown`].
    pub fn lookup(&self, item: &str, span: SpanKey) -> TypeInfo {
        self.lookup_entry(item, span)
            .map(|entry| entry.info.clone())
            .unwrap_or(TypeInfo::Unknown)
    }

    /// Convenience lookup by 1-based line and column.
    pub fn lookup_at(&self, item: &str, line: usize, column: usize) -> TypeInfo {
        self.lookup(item, SpanKey::new(line, column))
    }

    /// Number of declarations recorded.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the environment contains no declarations.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn collect_item_types(items: &[syn::Item], environment: &mut TypeEnvironment) {
    for item in items {
        let (name, span) = match item {
            syn::Item::Struct(item) => (Some(&item.ident), SpanKey::start_of(item)),
            syn::Item::Enum(item) => {
                environment.insert_enum(collect_enum(item));
                (Some(&item.ident), SpanKey::start_of(item))
            }
            syn::Item::Union(item) => (Some(&item.ident), SpanKey::start_of(item)),
            syn::Item::Type(item) => (Some(&item.ident), SpanKey::start_of(item)),
            syn::Item::Trait(item) => (Some(&item.ident), SpanKey::start_of(item)),
            syn::Item::Mod(module) => {
                if let Some((_, nested)) = &module.content {
                    collect_item_types(nested, environment);
                }
                (None, SpanKey::new(0, 0))
            }
            _ => (None, SpanKey::new(0, 0)),
        };
        if let Some(name) = name {
            let item = name.to_string();
            environment.insert(TypeEntry {
                item: item.clone(),
                span,
                scope_end_line: usize::MAX,
                info: TypeInfo::known(item),
                source: TypeSource::Annotation,
            });
        }
    }
}

fn collect_enum(item: &syn::ItemEnum) -> EnumInfo {
    let variants = item
        .variants
        .iter()
        .map(|variant| {
            let kind = match &variant.fields {
                syn::Fields::Unit => VariantKind::Unit,
                syn::Fields::Unnamed(fields) => VariantKind::Tuple(
                    fields
                        .unnamed
                        .iter()
                        .map(|field| TypeInfo::known(field.ty.to_token_stream().to_string()))
                        .collect(),
                ),
                syn::Fields::Named(fields) => VariantKind::Struct(
                    fields
                        .named
                        .iter()
                        .map(|field| EnumField {
                            name: field
                                .ident
                                .as_ref()
                                .map(ToString::to_string)
                                .unwrap_or_default(),
                            ty: TypeInfo::known(field.ty.to_token_stream().to_string()),
                        })
                        .collect(),
                ),
            };
            EnumVariant {
                name: variant.ident.to_string(),
                kind,
                span: SpanKey::start_of(variant),
            }
        })
        .collect();
    EnumInfo {
        name: item.ident.to_string(),
        span: SpanKey::start_of(item),
        variants,
    }
}

/// Local declarations and function return types used by conservative inference.
#[derive(Default)]
struct SourceTypes {
    enums: BTreeSet<String>,
    tuple_structs: BTreeSet<String>,
    unit_structs: BTreeSet<String>,
    returns: BTreeMap<String, BTreeSet<String>>,
}

impl SourceTypes {
    fn return_type(&self, name: &str) -> Option<&str> {
        let types = self.returns.get(name)?;
        if types.len() == 1 {
            types.iter().next().map(String::as_str)
        } else {
            None
        }
    }
}

fn collect_source_types(items: &[syn::Item], out: &mut SourceTypes) {
    for item in items {
        match item {
            syn::Item::Struct(item) => {
                let name = item.ident.to_string();
                match item.fields {
                    syn::Fields::Unnamed(_) => {
                        out.tuple_structs.insert(name);
                    }
                    syn::Fields::Unit => {
                        out.unit_structs.insert(name);
                    }
                    syn::Fields::Named(_) => {}
                }
            }
            syn::Item::Enum(item) => {
                out.enums.insert(item.ident.to_string());
            }
            syn::Item::Fn(item) => record_return_type(&item.sig, out),
            syn::Item::Impl(item) => {
                for impl_item in &item.items {
                    if let syn::ImplItem::Fn(function) = impl_item {
                        record_return_type(&function.sig, out);
                    }
                }
            }
            syn::Item::Mod(module) => {
                if let Some((_, nested)) = &module.content {
                    collect_source_types(nested, out);
                }
            }
            _ => {}
        }
    }
}

fn record_return_type(signature: &syn::Signature, out: &mut SourceTypes) {
    let Some(return_type) = rendered_return_type(signature) else {
        // Keep the name present so a conflicting later definition cannot make
        // an ambiguous return type look unambiguous.
        out.returns.entry(signature.ident.to_string()).or_default();
        return;
    };
    out.returns
        .entry(signature.ident.to_string())
        .or_default()
        .insert(return_type);
}

fn rendered_return_type(signature: &syn::Signature) -> Option<String> {
    let syn::ReturnType::Type(_, ty) = &signature.output else {
        return Some("()".to_string());
    };
    let text = ty.to_token_stream().to_string();
    let generic_names: BTreeSet<String> = signature
        .generics
        .params
        .iter()
        .filter_map(|param| match param {
            syn::GenericParam::Type(param) => Some(param.ident.to_string()),
            syn::GenericParam::Const(param) => Some(param.ident.to_string()),
            syn::GenericParam::Lifetime(_) => None,
        })
        .collect();
    let tokens: Vec<&str> = text
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|token| !token.is_empty())
        .collect();
    if tokens
        .iter()
        .any(|token| *token == "Self" || generic_names.contains(*token))
    {
        return None;
    }
    if text.starts_with("impl ") {
        return None;
    }
    Some(text)
}

fn is_type_like(name: &str) -> bool {
    name != "Self"
        && name
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_uppercase())
}

fn is_integer_type(name: &str) -> bool {
    matches!(
        name,
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "u256"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "i256"
            | "isize"
    )
}

fn infer_literal(literal: &syn::Lit) -> TypeInfo {
    match literal {
        syn::Lit::Bool(_) => TypeInfo::known("bool"),
        syn::Lit::Char(_) => TypeInfo::known("char"),
        syn::Lit::Str(_) => TypeInfo::known("&str"),
        syn::Lit::Byte(_) => TypeInfo::known("u8"),
        syn::Lit::ByteStr(_) => TypeInfo::known("&[u8]"),
        syn::Lit::Int(value) => {
            let suffix = value.suffix();
            if is_integer_type(suffix) {
                TypeInfo::known(suffix)
            } else {
                TypeInfo::Unknown
            }
        }
        syn::Lit::Float(value) => {
            let suffix = value.suffix();
            if matches!(suffix, "f32" | "f64") {
                TypeInfo::known(suffix)
            } else {
                TypeInfo::Unknown
            }
        }
        _ => TypeInfo::Unknown,
    }
}

fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

/// Infers a type for an unannotated initializer, returning `Unknown` whenever
/// more than one interpretation is possible.
fn infer_initializer(
    expr: &syn::Expr,
    environment: &TypeEnvironment,
    types: &SourceTypes,
) -> (TypeInfo, TypeSource) {
    match expr {
        syn::Expr::Lit(literal) => {
            let info = infer_literal(&literal.lit);
            let source = if info.is_known() {
                TypeSource::Literal
            } else {
                TypeSource::Unknown
            };
            (info, source)
        }
        syn::Expr::Paren(inner) => infer_initializer(&inner.expr, environment, types),
        syn::Expr::Group(inner) => infer_initializer(&inner.expr, environment, types),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Neg(_) | syn::UnOp::Not(_)) => {
            infer_initializer(&unary.expr, environment, types)
        }
        syn::Expr::Cast(cast) => (
            TypeInfo::known(cast.ty.to_token_stream().to_string()),
            TypeSource::Annotation,
        ),
        syn::Expr::Path(path) => {
            let segments = path_segments(&path.path);
            match segments.as_slice() {
                [name] => {
                    if types.unit_structs.contains(name) {
                        (TypeInfo::known(name), TypeSource::Constructor)
                    } else {
                        let info = environment.lookup(name, SpanKey::start_of(expr));
                        if info.is_known() {
                            (info, TypeSource::Binding)
                        } else {
                            (TypeInfo::Unknown, TypeSource::Unknown)
                        }
                    }
                }
                [.., base, variant] if types.enums.contains(base) && is_type_like(variant) => {
                    (TypeInfo::known(base), TypeSource::Constructor)
                }
                _ => (TypeInfo::Unknown, TypeSource::Unknown),
            }
        }
        syn::Expr::Struct(expr) => {
            let segments = path_segments(&expr.path);
            let name = match segments.as_slice() {
                [.., base, variant] if types.enums.contains(base) && is_type_like(variant) => {
                    Some(base.clone())
                }
                [.., name] if is_type_like(name) => Some(name.clone()),
                _ => None,
            };
            match name {
                Some(name) => (TypeInfo::known(name), TypeSource::Constructor),
                None => (TypeInfo::Unknown, TypeSource::Unknown),
            }
        }
        syn::Expr::Call(call) => {
            let syn::Expr::Path(path) = &*call.func else {
                return (TypeInfo::Unknown, TypeSource::Unknown);
            };
            let segments = path_segments(&path.path);
            match segments.as_slice() {
                [name] => {
                    if types.tuple_structs.contains(name) {
                        return (TypeInfo::known(name), TypeSource::Constructor);
                    }
                    match types.return_type(name) {
                        Some(return_type) => {
                            (TypeInfo::known(return_type), TypeSource::FunctionReturn)
                        }
                        None => (TypeInfo::Unknown, TypeSource::Unknown),
                    }
                }
                [.., owner, member] => {
                    if member == "new" && is_type_like(owner) {
                        return (TypeInfo::known(owner), TypeSource::Constructor);
                    }
                    if types.enums.contains(owner) && is_type_like(member) {
                        return (TypeInfo::known(owner), TypeSource::Constructor);
                    }
                    (TypeInfo::Unknown, TypeSource::Unknown)
                }
                _ => (TypeInfo::Unknown, TypeSource::Unknown),
            }
        }
        _ => (TypeInfo::Unknown, TypeSource::Unknown),
    }
}

struct TypeVisitor<'a> {
    environment: &'a mut TypeEnvironment,
    types: &'a SourceTypes,
    scopes: Vec<usize>,
}

impl TypeVisitor<'_> {
    fn current_scope_end(&self) -> usize {
        self.scopes.last().copied().unwrap_or(usize::MAX)
    }

    fn record(&mut self, item: String, span: SpanKey, info: TypeInfo, source: TypeSource) {
        self.environment.insert(TypeEntry {
            item,
            span,
            scope_end_line: self.current_scope_end(),
            info,
            source,
        });
    }

    fn record_parameters(&mut self, signature: &syn::Signature, body: &syn::Block) {
        let scope_end_line = body.span().end().line;
        // Generic type params are unconstrained unless a concrete type is visible at the use site.
        // Record them as Unknown so rules never assume they are a specific Soroban type.
        for param in &signature.generics.params {
            if let syn::GenericParam::Type(tp) = param {
                self.environment.insert(TypeEntry {
                    item: tp.ident.to_string(),
                    span: SpanKey::start_of(&tp.ident),
                    scope_end_line,
                    info: TypeInfo::Unknown,
                    source: TypeSource::Unknown,
                });
            }
        }
        for argument in &signature.inputs {
            let syn::FnArg::Typed(typed) = argument else {
                continue;
            };
            let syn::Pat::Ident(pattern) = &*typed.pat else {
                continue;
            };
            let info = match &*typed.ty {
                syn::Type::Infer(_) => TypeInfo::Unknown,
                ty => {
                    let rendered = ty.to_token_stream().to_string();
                    let base = rendered.trim();
                    let is_bare_generic =
                        signature.generics.type_params().any(|tp| tp.ident == base);
                    if is_bare_generic {
                        TypeInfo::Unknown
                    } else {
                        // Concrete types (including concrete generic instantiations like Vec<Address>)
                        // are recorded as known.
                        TypeInfo::known(rendered)
                    }
                }
            };
            self.environment.insert(TypeEntry {
                item: pattern.ident.to_string(),
                span: SpanKey::start_of(&*typed.pat),
                scope_end_line,
                info,
                source: TypeSource::Annotation,
            });
        }
    }

    fn resolve_scrutinee_type(&self, expr: &syn::Expr) -> TypeInfo {
        let expr = unwrap_expr(expr);
        let syn::Expr::Path(path) = expr else {
            return TypeInfo::Unknown;
        };
        if path.qself.is_some() || path.path.segments.len() != 1 {
            return TypeInfo::Unknown;
        }
        let Some(segment) = path.path.segments.first() else {
            return TypeInfo::Unknown;
        };
        let name = segment.ident.to_string();
        match self
            .environment
            .lookup_entry(&name, SpanKey::start_of(expr))
        {
            Some(entry) if entry.scope_end_line != usize::MAX => entry.info.clone(),
            _ => TypeInfo::Unknown,
        }
    }

    fn resolve_enum_from_type(&self, info: &TypeInfo) -> Option<EnumInfo> {
        let TypeInfo::Known(text) = info else {
            return None;
        };
        let name = base_type_name(text)?;
        self.environment.enum_info(&name).cloned()
    }

    fn resolve_variant_target(
        &self,
        qself_present: bool,
        path: &syn::Path,
        scrutinee: &TypeInfo,
        expected: PatternShape,
    ) -> Option<(EnumInfo, EnumVariant)> {
        if qself_present || path.segments.is_empty() {
            return None;
        }
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let variant_name = segments.last()?;
        let qualified_enum = if segments.len() >= 2 {
            segments.get(segments.len() - 2)
        } else {
            None
        };
        let enum_info = if scrutinee.is_known() {
            let resolved = self.resolve_enum_from_type(scrutinee)?;
            if qualified_enum.is_some_and(|qualified| qualified.as_str() != resolved.name.as_str())
            {
                return None;
            }
            resolved
        } else {
            let qualified = qualified_enum?;
            self.environment.enum_info(qualified)?.clone()
        };
        let variant = enum_info.variant(variant_name)?.clone();
        let shape_matches = matches!(
            (expected, &variant.kind),
            (PatternShape::Unit, VariantKind::Unit)
                | (PatternShape::Tuple, VariantKind::Tuple(_))
                | (PatternShape::Struct, VariantKind::Struct(_))
        );
        if !shape_matches {
            return None;
        }
        Some((enum_info, variant))
    }

    fn resolve_arm(&self, arm: &syn::Arm, scrutinee: &TypeInfo) -> MatchArm {
        let mut bindings = Vec::new();
        let pattern = self.resolve_arm_pattern(&arm.pat, scrutinee, &mut bindings);
        MatchArm {
            span: SpanKey::start_of(&arm.pat),
            scrutinee: scrutinee.clone(),
            pattern,
            bindings,
        }
    }

    fn resolve_arm_pattern(
        &self,
        pat: &syn::Pat,
        scrutinee: &TypeInfo,
        bindings: &mut Vec<PatternBinding>,
    ) -> ArmPattern {
        match pat {
            syn::Pat::Guard(guard) => self.resolve_arm_pattern(&guard.pat, scrutinee, bindings),
            syn::Pat::Paren(paren) => self.resolve_arm_pattern(&paren.pat, scrutinee, bindings),
            syn::Pat::Wild(_) => ArmPattern::Wildcard,
            syn::Pat::Path(path) => {
                match self.resolve_variant_target(
                    path.qself.is_some(),
                    &path.path,
                    scrutinee,
                    PatternShape::Unit,
                ) {
                    Some((enum_info, variant)) => ArmPattern::Variant {
                        enum_name: enum_info.name,
                        variant: variant.name,
                    },
                    None => ArmPattern::Unknown,
                }
            }
            syn::Pat::TupleStruct(tuple) => {
                match self.resolve_variant_target(
                    tuple.qself.is_some(),
                    &tuple.path,
                    scrutinee,
                    PatternShape::Tuple,
                ) {
                    Some((enum_info, variant)) => {
                        if let VariantKind::Tuple(fields) = &variant.kind {
                            self.bind_tuple_fields(&tuple.elems, fields, bindings);
                        }
                        ArmPattern::Variant {
                            enum_name: enum_info.name,
                            variant: variant.name,
                        }
                    }
                    None => {
                        for element in &tuple.elems {
                            collect_unknown_bindings(element, bindings);
                        }
                        ArmPattern::Unknown
                    }
                }
            }
            syn::Pat::Struct(structure) => {
                match self.resolve_variant_target(
                    structure.qself.is_some(),
                    &structure.path,
                    scrutinee,
                    PatternShape::Struct,
                ) {
                    Some((enum_info, variant)) => {
                        if let VariantKind::Struct(fields) = &variant.kind {
                            self.bind_struct_fields(&structure.fields, fields, bindings);
                        }
                        ArmPattern::Variant {
                            enum_name: enum_info.name,
                            variant: variant.name,
                        }
                    }
                    None => {
                        for field in &structure.fields {
                            collect_unknown_bindings(&field.pat, bindings);
                        }
                        ArmPattern::Unknown
                    }
                }
            }
            syn::Pat::Ident(ident) => {
                self.record_binding(pat, ident, scrutinee.clone(), bindings);
                if let Some((_, subpattern)) = &ident.subpat {
                    collect_unknown_bindings(subpattern, bindings);
                }
                ArmPattern::Unknown
            }
            syn::Pat::Or(or) => {
                for case in &or.cases {
                    collect_unknown_bindings(case, bindings);
                }
                ArmPattern::Unknown
            }
            syn::Pat::Reference(reference) => {
                collect_unknown_bindings(&reference.pat, bindings);
                ArmPattern::Unknown
            }
            syn::Pat::Type(typed) => self.resolve_arm_pattern(&typed.pat, scrutinee, bindings),
            other => {
                collect_unknown_bindings(other, bindings);
                ArmPattern::Unknown
            }
        }
    }

    fn bind_tuple_fields(
        &self,
        elements: &syn::punctuated::Punctuated<syn::Pat, syn::token::Comma>,
        fields: &[TypeInfo],
        bindings: &mut Vec<PatternBinding>,
    ) {
        let mut field_index = 0usize;
        let mut after_rest = false;
        for element in elements {
            if matches!(element, syn::Pat::Rest(_)) {
                after_rest = true;
                continue;
            }
            let field_ty = if after_rest {
                TypeInfo::Unknown
            } else {
                let ty = fields
                    .get(field_index)
                    .cloned()
                    .unwrap_or(TypeInfo::Unknown);
                field_index += 1;
                ty
            };
            self.bind_field_pattern(element, field_ty, bindings);
        }
    }

    fn bind_struct_fields(
        &self,
        patterns: &syn::punctuated::Punctuated<syn::FieldPat, syn::token::Comma>,
        fields: &[EnumField],
        bindings: &mut Vec<PatternBinding>,
    ) {
        for field_pattern in patterns {
            let field_ty = match &field_pattern.member {
                syn::Member::Named(name) => fields
                    .iter()
                    .find(|field| field.name == name.to_string())
                    .map(|field| field.ty.clone())
                    .unwrap_or(TypeInfo::Unknown),
                syn::Member::Unnamed(_) => TypeInfo::Unknown,
            };
            self.bind_field_pattern(&field_pattern.pat, field_ty, bindings);
        }
    }

    fn bind_field_pattern(
        &self,
        pat: &syn::Pat,
        field_ty: TypeInfo,
        bindings: &mut Vec<PatternBinding>,
    ) {
        match pat {
            syn::Pat::Paren(paren) => self.bind_field_pattern(&paren.pat, field_ty, bindings),
            syn::Pat::Type(typed) => {
                let annotated = TypeInfo::known(typed.ty.to_token_stream().to_string());
                self.bind_field_pattern(&typed.pat, annotated, bindings);
            }
            syn::Pat::Guard(guard) => self.bind_field_pattern(&guard.pat, field_ty, bindings),
            syn::Pat::Ident(ident) => {
                self.record_binding(pat, ident, field_ty, bindings);
                if let Some((_, subpattern)) = &ident.subpat {
                    collect_unknown_bindings(subpattern, bindings);
                }
            }
            syn::Pat::Wild(_) => {}
            syn::Pat::Reference(reference) => {
                collect_unknown_bindings(&reference.pat, bindings);
            }
            other => collect_unknown_bindings(other, bindings),
        }
    }

    fn record_binding(
        &self,
        pat: &syn::Pat,
        ident: &syn::PatIdent,
        ty: TypeInfo,
        bindings: &mut Vec<PatternBinding>,
    ) {
        let ty = if ident.by_ref.is_some() {
            match ty {
                TypeInfo::Known(name) => TypeInfo::known(format!("&{name}")),
                TypeInfo::Unknown => TypeInfo::Unknown,
            }
        } else {
            ty
        };
        bindings.push(PatternBinding {
            name: ident.ident.to_string(),
            span: SpanKey::start_of(pat),
            ty,
        });
    }
}

#[derive(Debug, Clone, Copy)]
enum PatternShape {
    Unit,
    Tuple,
    Struct,
}

fn unwrap_expr(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Paren(paren) => expr = &paren.expr,
            syn::Expr::Group(group) => expr = &group.expr,
            syn::Expr::Reference(reference) => expr = &reference.expr,
            _ => return expr,
        }
    }
}

fn base_type_name(text: &str) -> Option<String> {
    let compact: String = text
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let mut name = compact.as_str();
    loop {
        if let Some(rest) = name.strip_prefix('&') {
            name = rest;
            continue;
        }
        if let Some(rest) = name.strip_prefix("mut") {
            if rest
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_uppercase())
            {
                name = rest;
                continue;
            }
        }
        if name.starts_with('(') && name.ends_with(')') && name.len() >= 2 {
            name = &name[1..name.len() - 1];
            continue;
        }
        break;
    }
    let base = name.split('<').next().unwrap_or(name);
    let last = base.rsplit("::").next().unwrap_or(base);
    if last.is_empty() {
        None
    } else {
        Some(last.to_string())
    }
}

fn collect_unknown_bindings(pat: &syn::Pat, bindings: &mut Vec<PatternBinding>) {
    match pat {
        syn::Pat::Ident(ident) => {
            let first = ident.ident.to_string().chars().next();
            let looks_like_binding = ident.by_ref.is_some()
                || ident.mutability.is_some()
                || ident.subpat.is_some()
                || matches!(first, Some(character) if character.is_ascii_lowercase() || character == '_');
            if looks_like_binding {
                bindings.push(PatternBinding {
                    name: ident.ident.to_string(),
                    span: SpanKey::start_of(pat),
                    ty: TypeInfo::Unknown,
                });
            }
            if let Some((_, subpattern)) = &ident.subpat {
                collect_unknown_bindings(subpattern, bindings);
            }
        }
        syn::Pat::Paren(paren) => collect_unknown_bindings(&paren.pat, bindings),
        syn::Pat::Guard(guard) => collect_unknown_bindings(&guard.pat, bindings),
        syn::Pat::Reference(reference) => collect_unknown_bindings(&reference.pat, bindings),
        syn::Pat::Type(typed) => collect_unknown_bindings(&typed.pat, bindings),
        syn::Pat::Tuple(tuple) => {
            for element in &tuple.elems {
                collect_unknown_bindings(element, bindings);
            }
        }
        syn::Pat::TupleStruct(tuple) => {
            for element in &tuple.elems {
                collect_unknown_bindings(element, bindings);
            }
        }
        syn::Pat::Struct(structure) => {
            for field in &structure.fields {
                collect_unknown_bindings(&field.pat, bindings);
            }
        }
        syn::Pat::Slice(slice) => {
            for element in &slice.elems {
                collect_unknown_bindings(element, bindings);
            }
        }
        syn::Pat::Or(or) => {
            for case in &or.cases {
                collect_unknown_bindings(case, bindings);
            }
        }
        _ => {}
    }
}

impl<'ast> Visit<'ast> for TypeVisitor<'_> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.record_parameters(&node.sig, &node.block);
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.record_parameters(&node.sig, &node.block);
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.scopes.push(node.span().end().line);
        visit::visit_block(self, node);
        self.scopes.pop();
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let scrutinee = self.resolve_scrutinee_type(&node.expr);
        self.visit_expr(&node.expr);
        for arm in &node.arms {
            let arm_end_line = arm.span().end().line;
            let record = self.resolve_arm(arm, &scrutinee);
            let bindings = record.bindings.clone();
            self.environment.insert_match_arm(record);
            for binding in bindings {
                self.environment.insert(TypeEntry {
                    item: binding.name,
                    span: binding.span,
                    scope_end_line: arm_end_line,
                    info: binding.ty,
                    source: TypeSource::Annotation,
                });
            }
            self.scopes.push(arm_end_line);
            self.visit_pat(&arm.pat);
            self.visit_expr(&arm.body);
            self.scopes.pop();
        }
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        match &node.pat {
            syn::Pat::Type(typed) => {
                if let syn::Pat::Ident(pattern) = &*typed.pat {
                    self.record(
                        pattern.ident.to_string(),
                        SpanKey::start_of(&*typed.pat),
                        TypeInfo::known(typed.ty.to_token_stream().to_string()),
                        TypeSource::Annotation,
                    );
                }
            }
            syn::Pat::Ident(pattern) => {
                let (info, source) = match &node.init {
                    Some(init) => infer_initializer(&init.expr, self.environment, self.types),
                    None => (TypeInfo::Unknown, TypeSource::Unknown),
                };
                self.record(
                    pattern.ident.to_string(),
                    SpanKey::start_of(&node.pat),
                    info,
                    source,
                );
            }
            _ => {}
        }
        visit::visit_local(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn environment(source: &str) -> TypeEnvironment {
        let parsed = crate::source::parse_source(Path::new("src/lib.rs"), Path::new("."), source);
        TypeEnvironment::from_source(&parsed)
    }

    fn entry<'a>(environment: &'a TypeEnvironment, item: &str, ty: &str) -> &'a TypeEntry {
        environment
            .entries()
            .find(|entry| entry.item == item && entry.info.name() == Some(ty))
            .unwrap_or_else(|| panic!("missing {item}: {ty} entry"))
    }

    #[test]
    fn looks_up_parameters_and_locals() {
        let environment = environment(
            "fn f(amount: u32) {\n\
                 let limit: u64 = 1;\n\
                 let _ = (amount, limit);\n\
             }",
        );
        let amount = entry(&environment, "amount", "u32");
        assert_eq!(
            environment.lookup("amount", amount.span),
            TypeInfo::known("u32")
        );
        let limit = entry(&environment, "limit", "u64");
        assert_eq!(
            environment.lookup("limit", limit.span),
            TypeInfo::known("u64")
        );
    }

    #[test]
    fn shadowed_locals_resolve_to_the_innermost_declaration() {
        let environment = environment(
            "fn f() {\n\
                 let value: u32 = 1;\n\
                 {\n\
                     let value: u64 = 2;\n\
                     let _ = value;\n\
                 }\n\
                 let _ = value;\n\
             }",
        );
        let outer = entry(&environment, "value", "u32");
        let inner = entry(&environment, "value", "u64");

        assert_eq!(
            environment.lookup("value", inner.span),
            TypeInfo::known("u64")
        );
        assert_eq!(environment.lookup_at("value", 7, 5), TypeInfo::known("u32"));
        assert_eq!(
            environment.lookup("value", outer.span),
            TypeInfo::known("u32")
        );
    }

    #[test]
    fn untyped_shadowing_declaration_is_unknown() {
        let environment = environment(
            "fn f() {\n\
                 let value: u32 = 1;\n\
                 let value = 2;\n\
                 let _ = value;\n\
             }",
        );
        let shadow = environment
            .entries()
            .find(|entry| entry.item == "value" && entry.info == TypeInfo::Unknown)
            .expect("untyped shadow entry");
        assert_eq!(environment.lookup("value", shadow.span), TypeInfo::Unknown);
        assert_eq!(environment.lookup_at("value", 4, 5), TypeInfo::Unknown);
    }

    #[test]
    fn missing_entries_and_out_of_scope_lookups_return_unknown() {
        let environment = environment("fn f() {\n    let value: u32 = 1;\n}\n");
        assert_eq!(environment.lookup_at("missing", 2, 5), TypeInfo::Unknown);
        assert!(environment.get("value", SpanKey::new(99, 1)).is_none());
        assert_eq!(environment.lookup_at("value", 99, 1), TypeInfo::Unknown);
    }

    #[test]
    fn parses_fail_gracefully_with_an_empty_environment() {
        let parsed =
            crate::source::parse_source(Path::new("src/broken.rs"), Path::new("."), "fn broken( {");
        let environment = TypeEnvironment::from_source(&parsed);
        assert!(environment.is_empty());
        assert_eq!(environment.lookup_at("anything", 1, 1), TypeInfo::Unknown);
    }

    #[test]
    fn generic_params_remain_unknown_but_concrete_instantiations_are_known() {
        let environment = environment(
            "struct Wrapper<T> { value: T }\n\
             fn generic<T>(value: T, addr: Address) {\n    let _ = (value, addr);\n}\n\
             fn concrete() { let v: Vec<Address> = Vec::new(&env); let _ = v; }\n",
        );
        // Unconstrained generic param type should not be guessed as a concrete type.
        let t_param = environment
            .entries()
            .find(|e| e.item == "T" && e.info == TypeInfo::Unknown)
            .expect("T entry");
        assert_eq!(t_param.info, TypeInfo::Unknown);
        let value = environment
            .entries()
            .find(|e| e.item == "value")
            .expect("value entry");
        assert_eq!(value.info, TypeInfo::Unknown);
        // Concrete parameter/type annotations remain known.
        let addr = environment
            .entries()
            .find(|e| e.item == "addr")
            .expect("addr entry");
        assert_eq!(addr.info, TypeInfo::known("Address"));
        let v = environment
            .entries()
            .find(|e| e.item == "v")
            .expect("v entry");
        assert!(matches!(v.info, TypeInfo::Known(_)));
        let rendered = v.info.name().unwrap_or_default().replace(' ', "");
        assert_eq!(rendered, "Vec<Address>");
    }
}
