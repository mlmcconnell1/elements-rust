//! Conservative type-use evidence for Rust syntax.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::Span;
use syn::{
    ExprStruct, GenericParam, Item, ItemFn, ItemImpl, ItemMod, Type, UseTree,
    spanned::Spanned,
    visit::{self, Visit},
};

use super::{Evidence, Role, Site, SourceFile, TypeAnchor};

/// Finds Rust type-use candidates for one exact registered type anchor.
///
/// Matching is limited to declarations in the same package/module and to
/// explicit `use` aliases whose written path identifies that declaration.
/// Unsupported or ambiguous name resolution remains visible as an unconfirmed
/// site instead of being attributed by basename.
#[must_use]
pub fn analyze(files: &[SourceFile], types: &[TypeAnchor], target: &TypeAnchor) -> Evidence {
    let mut evidence = Evidence::default();
    let targets: BTreeMap<_, _> = files
        .iter()
        .filter_map(|f| Some((f.path.as_str(), f.rust_target.as_ref()?)))
        .collect();

    for source in files {
        let parsed = match syn::parse_file(&source.source) {
            Ok(parsed) => parsed,
            Err(error) => {
                evidence
                    .limits
                    .push(format!("{}: rust_parse_error: {error}", source.path));
                continue;
            }
        };

        let mut visitor = UseVisitor {
            source,
            targets: &targets,
            types,
            target,
            evidence: &mut evidence,
            module: source.module.clone(),
            aliases: BTreeMap::new(),
            conflicting_imports: BTreeMap::new(),
            cfg_imports: BTreeSet::new(),
            generic_types: BTreeSet::new(),
            local_type_scopes: Vec::new(),
            cfg_gated: false,
            owner: source.module.clone(),
            role: None,
        };
        visitor.visit_module_items(&parsed.items, source.module.clone());
        visitor
            .evidence
            .limits
            .push(format!("{}:rust_inferred_uses_not_analyzed", source.path));
    }

    evidence.sites.sort();
    evidence.sites.dedup();
    evidence.limits.sort();
    evidence.limits.dedup();
    evidence
}

struct UseVisitor<'a> {
    source: &'a SourceFile,
    targets: &'a BTreeMap<&'a str, &'a super::RustTarget>,
    types: &'a [TypeAnchor],
    target: &'a TypeAnchor,
    evidence: &'a mut Evidence,
    module: String,
    aliases: BTreeMap<String, String>,
    conflicting_imports: BTreeMap<String, BTreeSet<String>>,
    cfg_imports: BTreeSet<String>,
    generic_types: BTreeSet<String>,
    local_type_scopes: Vec<BTreeSet<String>>,
    cfg_gated: bool,
    owner: String,
    role: Option<Role>,
}

impl UseVisitor<'_> {
    fn visit_module_items(&mut self, items: &[Item], module: String) {
        let previous_module = std::mem::replace(&mut self.module, module.clone());
        let previous_owner = std::mem::replace(&mut self.owner, module);
        let previous_aliases = std::mem::take(&mut self.aliases);
        let previous_conflicts = std::mem::take(&mut self.conflicting_imports);
        let previous_cfg_imports = std::mem::take(&mut self.cfg_imports);
        for item in items {
            match item {
                Item::Use(item) => self.insert_use(&item.tree, attributes_have_cfg(&item.attrs)),
                Item::ExternCrate(item) => {
                    let alias = item
                        .rename
                        .as_ref()
                        .map_or_else(|| item.ident.to_string(), |(_, name)| name.to_string());
                    self.insert_alias(alias, item.ident.to_string());
                }
                _ => {}
            }
        }
        for name in items.iter().filter_map(item_type_name) {
            if let Some(imported) = self.aliases.get(&name).cloned() {
                self.conflicting_imports
                    .entry(name)
                    .or_default()
                    .insert(imported);
            }
        }
        for item in items {
            self.visit_item(item);
        }
        self.aliases = previous_aliases;
        self.conflicting_imports = previous_conflicts;
        self.cfg_imports = previous_cfg_imports;
        self.module = previous_module;
        self.owner = previous_owner;
    }

    fn insert_use(&mut self, tree: &UseTree, cfg_gated: bool) {
        flatten_use(tree, "", &mut |name, path| {
            self.insert_alias(name.clone(), path);
            if cfg_gated {
                self.cfg_imports.insert(name);
            }
        });
    }

    fn insert_alias(&mut self, name: String, path: String) {
        if let Some(previous) = self.aliases.get(&name) {
            if previous != &path {
                let candidates = self.conflicting_imports.entry(name).or_default();
                candidates.insert(previous.clone());
                candidates.insert(path);
            }
        } else {
            self.aliases.insert(name, path);
        }
    }

    fn enter_cfg(&mut self, attributes: &[syn::Attribute]) -> bool {
        let gated = attributes.iter().any(|attribute| {
            attribute.path().is_ident("cfg") || attribute.path().is_ident("cfg_attr")
        });
        if gated {
            self.evidence
                .limits
                .push(format!("{}:rust_cfg_conditional_syntax", self.source.path));
        }
        let previous = self.cfg_gated;
        self.cfg_gated |= gated;
        previous
    }

    fn visit_annotation(&mut self, ty: &Type, role: Role) {
        let previous_role = self.role.replace(role);
        self.visit_type(ty);
        self.role = previous_role;
    }

    fn visit_function(&mut self, function: &syn::Signature, body: Option<&syn::Block>) {
        let previous_generics = self.generic_types.clone();
        self.add_generic_parameters(&function.generics.params);
        let previous_owner = std::mem::replace(
            &mut self.owner,
            format!("{}::{}", self.module, function.ident),
        );
        for argument in &function.inputs {
            if let syn::FnArg::Typed(argument) = argument {
                self.visit_annotation(&argument.ty, Role::Accepts);
            }
        }
        if let syn::ReturnType::Type(_, ty) = &function.output {
            self.visit_annotation(ty, Role::Returns);
        }
        if let Some(body) = body {
            self.visit_block(body);
        }
        self.owner = previous_owner;
        self.generic_types = previous_generics;
    }

    fn visit_signature(&mut self, signature: &syn::Signature, owner: String) {
        let previous_generics = self.generic_types.clone();
        self.add_generic_parameters(&signature.generics.params);
        let previous_owner = std::mem::replace(&mut self.owner, owner);
        for argument in &signature.inputs {
            if let syn::FnArg::Typed(argument) = argument {
                self.visit_annotation(&argument.ty, Role::Accepts);
            }
        }
        if let syn::ReturnType::Type(_, ty) = &signature.output {
            self.visit_annotation(ty, Role::Returns);
        }
        self.owner = previous_owner;
        self.generic_types = previous_generics;
    }

    fn add_generic_parameters(
        &mut self,
        parameters: &syn::punctuated::Punctuated<GenericParam, syn::Token![,]>,
    ) {
        for parameter in parameters {
            if let GenericParam::Type(parameter) = parameter {
                self.generic_types.insert(parameter.ident.to_string());
                if !parameter.bounds.is_empty() {
                    self.evidence.limits.push(format!(
                        "{}:rust_generic_constraints_not_reported",
                        self.source.path
                    ));
                }
            }
        }
    }

    fn record_path(&mut self, span: Span, written_path: String, fallback: Option<Role>) {
        let Some(role) = self.role.or(fallback) else {
            return;
        };
        if is_single_identifier(&written_path) && self.generic_types.contains(&written_path) {
            return;
        }
        let local_shadow = is_single_identifier(&written_path)
            && self
                .local_type_scopes
                .iter()
                .rev()
                .any(|scope| scope.contains(&written_path));
        let (resolved, reason) = self.resolve_path(&written_path);
        if resolved.as_deref().is_some_and(|id| id != self.target.id) {
            return;
        }
        if resolved.is_none() && reason.is_none() {
            return;
        }
        let confirmed = !local_shadow && resolved.as_deref() == Some(self.target.id.as_str());
        let location = span.start();
        let offset = span.byte_range().start;
        let column = self
            .source
            .source
            .get(..offset)
            .map_or(location.column + 1, |prefix| {
                offset - prefix.rfind('\n').map_or(0, |newline| newline + 1) + 1
            });
        let syntax = if role == Role::Constructs {
            "struct_literal"
        } else {
            "type_annotation"
        };
        self.evidence.sites.push(Site {
            path: self.source.path.clone(),
            line: location.line,
            column,
            owner: self.owner.clone(),
            role,
            syntax: syntax.into(),
            written: written_path,
            confirmed: confirmed && !self.cfg_gated,
            reason: if self.cfg_gated {
                Some("syntax is cfg-gated".into())
            } else if local_shadow {
                Some("block-local type shadows this name".into())
            } else if confirmed {
                None
            } else {
                reason
            },
        });
    }

    fn resolve_path(&self, written: &str) -> (Option<String>, Option<String>) {
        let segments: Vec<_> = written.split("::").collect();
        let first = segments.first().copied().unwrap_or_default();
        if let Some(paths) = self.conflicting_imports.get(first)
            && paths
                .iter()
                .any(|path| path.rsplit("::").next() == Some(self.target.name.as_str()))
        {
            return (None, Some("conflicting imports prevent resolution".into()));
        }
        let expanded = if let Some(imported) = self.aliases.get(first) {
            let mut expanded: Vec<_> = imported.split("::").collect();
            expanded.extend(segments.iter().skip(1).copied());
            expanded.join("::")
        } else {
            written.to_owned()
        };
        let expanded_segments: Vec<_> = expanded.split("::").collect();
        let candidate_name = expanded_segments.last().copied().unwrap_or_default();
        if candidate_name != self.target.name {
            return (None, None);
        }
        if self.cfg_imports.contains(first) {
            return (None, Some("import is cfg-gated".into()));
        }

        if let Some(external_name) = expanded_segments.first()
            && !matches!(*external_name, "crate" | "self" | "super")
            && let Some(directory) = self.source.extern_crates.get(*external_name)
        {
            return self.resolve_external(&expanded, directory);
        }

        let unresolved = if expanded_segments.len() > 1
            && !matches!(expanded_segments[0], "crate" | "self" | "super")
            && !self.aliases.contains_key(expanded_segments[0])
        {
            Some("external crate is not witnessed by a local path dependency".into())
        } else {
            Some("no unique registered declaration matches this path".into())
        };
        let (candidate_module, candidate_name) = canonical_module_and_name(&expanded, &self.module);
        let ids = self.types.iter().filter(|anchor| {
            anchor.package == self.source.package
                && self.source.rust_target.as_ref().is_none_or(|scope| {
                    self.targets.get(anchor.path.as_str()).copied() == Some(scope)
                })
                && anchor.name == candidate_name
                && normalized_module(&anchor.module) == normalized_module(&candidate_module)
        });
        let (resolved, reason) = unique_anchor(ids.map(|anchor| anchor.id.clone()));
        if resolved.is_some() {
            (resolved, None)
        } else if reason
            .as_deref()
            .is_some_and(|reason| reason.contains("multiple registered"))
        {
            (None, reason)
        } else {
            (None, unresolved.or(reason))
        }
    }

    fn resolve_external(&self, written: &str, directory: &str) -> (Option<String>, Option<String>) {
        let segments: Vec<_> = written.split("::").collect();
        let Some((_, remainder)) = segments.split_first() else {
            return (None, Some("invalid external type path".into()));
        };
        let name = remainder.last().copied().unwrap_or_default();
        let written_module = remainder[..remainder.len().saturating_sub(1)].join("::");
        let ids = self.types.iter().filter(|anchor| {
            anchor.name == name
                && self.targets.get(anchor.path.as_str()).map_or_else(
                    || path_is_within(&anchor.path, directory),
                    |scope| {
                        scope.kind == "lib"
                            && (scope.directory == directory
                                || (scope.directory == "." && directory.is_empty()))
                    },
                )
                && normalized_module(&anchor.module) == normalized_module(&written_module)
        });
        unique_anchor(ids.map(|anchor| anchor.id.clone()))
    }
}

impl<'ast> Visit<'ast> for UseVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let has_cfg = item_has_cfg(node);
        if has_cfg {
            self.evidence
                .limits
                .push(format!("{}:rust_cfg_conditional_syntax", self.source.path));
        }
        let previous_cfg = self.cfg_gated;
        self.cfg_gated |= has_cfg;
        visit::visit_item(self, node);
        self.cfg_gated = previous_cfg;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let previous_cfg = self.enter_cfg(&node.attrs);
        self.visit_function(&node.sig, Some(&node.block));
        self.cfg_gated = previous_cfg;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let previous_cfg = self.enter_cfg(&node.attrs);
        let owner = format!("{}::{}", self.owner, node.sig.ident);
        self.visit_signature(&node.sig, owner.clone());
        let previous_owner = std::mem::replace(&mut self.owner, owner);
        let previous_generics = self.generic_types.clone();
        self.add_generic_parameters(&node.sig.generics.params);
        self.visit_block(&node.block);
        self.generic_types = previous_generics;
        self.owner = previous_owner;
        self.cfg_gated = previous_cfg;
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        let previous_owner =
            std::mem::replace(&mut self.owner, format!("{}::{}", self.module, node.ident));
        let previous_generics = self.generic_types.clone();
        self.add_generic_parameters(&node.generics.params);
        for field in &node.fields {
            self.visit_field_type(&field.attrs, &field.ty);
        }
        self.generic_types = previous_generics;
        self.owner = previous_owner;
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        let previous_owner =
            std::mem::replace(&mut self.owner, format!("{}::{}", self.module, node.ident));
        let previous_generics = self.generic_types.clone();
        self.add_generic_parameters(&node.generics.params);
        for variant in &node.variants {
            let previous_cfg = self.enter_cfg(&variant.attrs);
            for field in &variant.fields {
                self.visit_field_type(&field.attrs, &field.ty);
            }
            self.cfg_gated = previous_cfg;
        }
        self.generic_types = previous_generics;
        self.owner = previous_owner;
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if let Some((_, items)) = &node.content {
            self.visit_module_items(items, join_path(&self.module, &node.ident.to_string()));
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let previous_generics = self.generic_types.clone();
        self.add_generic_parameters(&node.generics.params);
        let previous_owner =
            std::mem::replace(&mut self.owner, format!("{}::{}", self.module, node.ident));
        for item in &node.items {
            if let syn::TraitItem::Fn(function) = item {
                let previous_cfg = self.enter_cfg(&function.attrs);
                let owner = format!("{}::{}", self.owner, function.sig.ident);
                self.visit_signature(&function.sig, owner.clone());
                if let Some(body) = &function.default {
                    let outer = std::mem::replace(&mut self.owner, owner);
                    let generics = self.generic_types.clone();
                    self.add_generic_parameters(&function.sig.generics.params);
                    self.visit_block(body);
                    self.generic_types = generics;
                    self.owner = outer;
                }
                self.cfg_gated = previous_cfg;
            }
        }
        self.owner = previous_owner;
        self.generic_types = previous_generics;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let previous_generics = self.generic_types.clone();
        self.add_generic_parameters(&node.generics.params);
        let previous_owner = self.owner.clone();
        let self_type = type_label(&node.self_ty);
        self.owner = if let Some((_, path, _)) = &node.trait_ {
            format!("{}::{} for {}", self.module, path_label(path), self_type)
        } else {
            format!("{}::{}", self.module, self_type)
        };
        for item in &node.items {
            if let syn::ImplItem::Fn(function) = item {
                self.visit_impl_item_fn(function);
            }
        }
        self.owner = previous_owner;
        self.generic_types = previous_generics;
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        if let Some(qself) = &node.qself {
            self.evidence
                .limits
                .push(format!("{}:rust_associated_type_syntax", self.source.path));
            self.visit_type(&qself.ty);
            return;
        }
        self.record_path(node.path.span(), path_label(&node.path), None);
        for segment in &node.path.segments {
            match &segment.arguments {
                syn::PathArguments::AngleBracketed(arguments) => {
                    for argument in &arguments.args {
                        match argument {
                            syn::GenericArgument::Type(ty) => self.visit_type(ty),
                            syn::GenericArgument::AssocType(binding) => {
                                self.visit_type(&binding.ty);
                            }
                            syn::GenericArgument::Constraint(_) => self
                                .evidence
                                .limits
                                .push(format!("{}:rust_associated_type_syntax", self.source.path)),
                            _ => {}
                        }
                    }
                }
                syn::PathArguments::Parenthesized(arguments) => {
                    for ty in &arguments.inputs {
                        self.visit_type(ty);
                    }
                    if let syn::ReturnType::Type(_, ty) = &arguments.output {
                        self.visit_type(ty);
                    }
                }
                syn::PathArguments::None => {}
            }
        }
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        let written = path_label(&node.path);
        self.record_path(node.path.span(), written, Some(Role::Constructs));
        for field in &node.fields {
            self.visit_expr(&field.expr);
        }
        if let Some(rest) = &node.rest {
            self.visit_expr(rest);
        }
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let previous_aliases = self.aliases.clone();
        let previous_conflicts = self.conflicting_imports.clone();
        let previous_cfg_imports = self.cfg_imports.clone();
        let local_types = node
            .stmts
            .iter()
            .filter_map(|statement| match statement {
                syn::Stmt::Item(item) => item_type_name(item),
                _ => None,
            })
            .collect();
        self.local_type_scopes.push(local_types);
        // Item imports are in scope throughout their enclosing block.
        for statement in &node.stmts {
            if let syn::Stmt::Item(Item::Use(item)) = statement {
                self.insert_use(&item.tree, attributes_have_cfg(&item.attrs));
            }
        }
        for statement in &node.stmts {
            self.visit_stmt(statement);
        }
        self.aliases = previous_aliases;
        self.conflicting_imports = previous_conflicts;
        self.cfg_imports = previous_cfg_imports;
        self.local_type_scopes.pop();
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let location = node.span().start();
        self.evidence.limits.push(format!(
            "{}:{}:{}:rust_macro_body_unexpanded",
            self.source.path,
            location.line,
            location.column + 1
        ));
    }
}

impl UseVisitor<'_> {
    fn visit_field_type(&mut self, attrs: &[syn::Attribute], ty: &Type) {
        let previous_cfg = self.enter_cfg(attrs);
        self.visit_annotation(ty, Role::Stores);
        self.cfg_gated = previous_cfg;
    }
}

fn flatten_use(tree: &UseTree, prefix: &str, insert: &mut impl FnMut(String, String)) {
    match tree {
        UseTree::Path(path) => {
            let prefix = join_path(prefix, &path.ident.to_string());
            flatten_use(&path.tree, &prefix, insert);
        }
        UseTree::Name(name) => {
            let written = join_path(prefix, &name.ident.to_string());
            insert(name.ident.to_string(), written);
        }
        UseTree::Rename(rename) => {
            let written = join_path(prefix, &rename.ident.to_string());
            insert(rename.rename.to_string(), written);
        }
        UseTree::Group(group) => {
            for item in &group.items {
                flatten_use(item, prefix, insert);
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn item_has_cfg(item: &Item) -> bool {
    let attributes = match item {
        Item::Const(value) => &value.attrs,
        Item::Enum(value) => &value.attrs,
        Item::ExternCrate(value) => &value.attrs,
        Item::Fn(value) => &value.attrs,
        Item::ForeignMod(value) => &value.attrs,
        Item::Impl(value) => &value.attrs,
        Item::Macro(value) => &value.attrs,
        Item::Mod(value) => &value.attrs,
        Item::Static(value) => &value.attrs,
        Item::Struct(value) => &value.attrs,
        Item::Trait(value) => &value.attrs,
        Item::TraitAlias(value) => &value.attrs,
        Item::Type(value) => &value.attrs,
        Item::Union(value) => &value.attrs,
        Item::Use(value) => &value.attrs,
        _ => return false,
    };
    attributes_have_cfg(attributes)
}

fn attributes_have_cfg(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| attribute.path().is_ident("cfg") || attribute.path().is_ident("cfg_attr"))
}

fn item_type_name(item: &Item) -> Option<String> {
    match item {
        Item::Enum(value) => Some(value.ident.to_string()),
        Item::Struct(value) => Some(value.ident.to_string()),
        Item::Trait(value) => Some(value.ident.to_string()),
        Item::Type(value) => Some(value.ident.to_string()),
        Item::Union(value) => Some(value.ident.to_string()),
        _ => None,
    }
}

fn unique_anchor(ids: impl Iterator<Item = String>) -> (Option<String>, Option<String>) {
    let unique: BTreeSet<_> = ids.collect();
    match unique.len() {
        0 => (
            None,
            Some("no unique registered declaration matches this path".into()),
        ),
        1 => (unique.into_iter().next(), None),
        _ => (
            None,
            Some("multiple registered declarations match this path".into()),
        ),
    }
}

fn is_single_identifier(path: &str) -> bool {
    !path.is_empty() && !path.contains("::")
}

fn path_is_within(path: &str, directory: &str) -> bool {
    let directory = directory.trim_matches('/');
    path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn canonical_module_and_name(written: &str, current_module: &str) -> (String, String) {
    let mut segments: Vec<_> = written
        .split("::")
        .filter(|part| !part.is_empty())
        .collect();
    if segments.first() == Some(&"crate") {
        segments.remove(0);
        return split_module_name(&segments.join("::"));
    }
    if segments.first() == Some(&"self") {
        segments.remove(0);
        let suffix = segments.join("::");
        return split_module_name(&join_path(current_module, &suffix));
    }
    if segments.first() == Some(&"super") {
        let mut module: Vec<_> = current_module.split("::").collect();
        while segments.first() == Some(&"super") {
            segments.remove(0);
            module.pop();
        }
        let suffix = segments.join("::");
        let parent = module.join("::");
        return split_module_name(&join_path(&parent, &suffix));
    }
    if segments.len() > 1 {
        split_module_name(&segments.join("::"))
    } else {
        (
            current_module.to_owned(),
            segments.first().copied().unwrap_or_default().to_owned(),
        )
    }
}

fn split_module_name(path: &str) -> (String, String) {
    match path.rsplit_once("::") {
        Some((module, name)) => (module.to_owned(), name.to_owned()),
        None => (String::new(), path.to_owned()),
    }
}

fn join_path(prefix: &str, segment: &str) -> String {
    if prefix.is_empty() {
        segment.to_owned()
    } else if segment.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}::{segment}")
    }
}

fn path_label(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn type_label(ty: &Type) -> String {
    match ty {
        Type::Path(path) => path_label(&path.path),
        _ => "Self".to_owned(),
    }
}

fn normalized_module(module: &str) -> &str {
    if module == "crate" {
        ""
    } else {
        module.strip_prefix("crate::").unwrap_or(module)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(id: &str, path: &str, package: &str, module: &str) -> TypeAnchor {
        TypeAnchor {
            id: id.into(),
            path: path.into(),
            name: "Receipt".into(),
            qualified_name: format!("{module}::Receipt"),
            package: package.into(),
            module: module.into(),
        }
    }

    fn source(path: &str, package: &str, module: &str, text: &str) -> SourceFile {
        SourceFile {
            path: path.into(),
            source: text.into(),
            package: package.into(),
            module: module.into(),
            ..SourceFile::default()
        }
    }

    #[test]
    fn type_parameter_does_not_confirm_a_same_named_registered_type() {
        let target = anchor("type:receipt", "src/model.rs", "app", "crate::model");
        let file = source(
            "src/service.rs",
            "app",
            "crate::service",
            "fn f<Receipt>(r: Receipt) {}\nfn associated<T: Trait>(value: <T as Trait>::Receipt) {}\n",
        );

        let evidence = analyze(&[file], std::slice::from_ref(&target), &target);

        assert!(evidence.sites.is_empty());
        assert!(
            evidence
                .limits
                .iter()
                .any(|limit| limit.contains("rust_associated_type_syntax"))
        );
    }

    #[test]
    fn impl_generics_and_utf8_columns_preserve_identity_and_location() {
        let target = anchor("type:receipt", "src/lib.rs", "app", "crate");
        let declaration = "fn accented(é: u8, r: Receipt) {}";
        let text = format!(
            "{declaration}\nimpl<Receipt> Boxed<Receipt> {{ fn unwrap(self) -> Receipt {{ self.0 }} }}"
        );
        let file = source("src/lib.rs", "app", "crate", &text);
        let evidence = analyze(&[file], std::slice::from_ref(&target), &target);
        assert_eq!(evidence.sites.len(), 1);
        assert_eq!(
            evidence.sites[0].column,
            declaration.find("Receipt").unwrap() + 1
        );
        assert!(evidence.sites[0].confirmed);
    }

    #[test]
    fn same_package_binary_and_library_have_distinct_crate_roots() {
        let library = anchor("type:lib", "src/lib.rs", "demo", "crate");
        let binary = anchor("type:bin", "src/main.rs", "demo", "crate");
        let files = [("src/lib.rs", "lib"), ("src/main.rs", "bin")].map(|(path, kind)| {
            let mut file = source(
                path,
                "demo",
                "crate",
                "struct Receipt; fn use_it(_: crate::Receipt) {}",
            );
            file.rust_target = Some(crate::type_uses::RustTarget {
                directory: ".".into(),
                kind: kind.into(),
                name: "demo".into(),
            });
            file
        });
        let evidence = analyze(&files, &[library.clone(), binary], &library);
        assert_eq!(evidence.sites.len(), 1);
        assert!(evidence.sites[0].confirmed);
        assert_eq!(evidence.sites[0].path, "src/lib.rs");
    }

    #[test]
    fn inline_modules_and_block_imports_keep_their_own_namespaces() {
        let target = anchor("type:model-receipt", "src/model.rs", "app", "crate::model");
        let nested = anchor("type:nested-receipt", "src/lib.rs", "app", "crate::nested");
        let file = source(
            "src/lib.rs",
            "app",
            "crate",
            "mod nested {\n    struct Receipt;\n    fn own(value: Receipt) {}\n    use crate::model::Receipt as Alias;\n    fn imported(value: Alias) {}\n    fn local() {\n        use crate::model::Receipt as Local;\n        let _ = Local { value: 1 };\n    }\n}\n",
        );

        let evidence = analyze(&[file], &[target.clone(), nested], &target);

        assert_eq!(evidence.sites.len(), 2);
        assert!(evidence.sites.iter().all(|site| site.confirmed));
        assert!(
            evidence.sites.iter().any(|site| {
                site.owner == "crate::nested::imported" && site.role == Role::Accepts
            })
        );
        assert!(
            evidence.sites.iter().any(|site| {
                site.owner == "crate::nested::local" && site.role == Role::Constructs
            })
        );
    }

    #[test]
    fn external_aliases_require_a_witnessed_dependency_and_exact_anchor() {
        let target = anchor(
            "type:receipt-one",
            "receipt-one/src/lib.rs",
            "receipt-one",
            "crate",
        );
        let mut file = source(
            "consumer/src/lib.rs",
            "consumer",
            "crate",
            "use receipt_one::Receipt as Alias;\nfn build(value: Alias) -> Alias { Alias { value: 7 } }\n",
        );
        file.extern_crates
            .insert("receipt_one".into(), "receipt-one".into());

        let evidence = analyze(&[file.clone()], std::slice::from_ref(&target), &target);
        let mut sites = evidence
            .sites
            .iter()
            .filter(|site| site.confirmed)
            .collect::<Vec<_>>();
        sites.sort_by_key(|site| (site.line, site.column));
        assert_eq!(
            sites
                .iter()
                .map(|site| (site.role, site.line, site.column))
                .collect::<Vec<_>>(),
            vec![
                (Role::Accepts, 2, 17),
                (Role::Returns, 2, 27),
                (Role::Constructs, 2, 35),
            ]
        );
        assert!(sites.iter().all(|site| site.path == "consumer/src/lib.rs"));

        file.extern_crates.clear();
        let evidence = analyze(&[file], std::slice::from_ref(&target), &target);
        assert!(!evidence.sites.iter().any(|site| site.confirmed));
        assert!(evidence.sites.iter().all(|site| {
            site.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("not witnessed"))
        }));
    }

    #[test]
    fn block_local_type_declaration_blocks_import_based_confirmation() {
        let target = anchor("type:receipt", "src/model.rs", "app", "crate::model");
        let file = source(
            "src/service.rs",
            "app",
            "crate::service",
            "use crate::model::Receipt as Alias;\nfn local() { struct Alias; let _ = Alias {}; struct Unrelated; let _ = Unrelated {}; }\n",
        );

        let evidence = analyze(&[file], std::slice::from_ref(&target), &target);

        assert_eq!(evidence.sites.len(), 1);
        assert!(!evidence.sites[0].confirmed);
        assert_eq!(
            evidence.sites[0].reason.as_deref(),
            Some("block-local type shadows this name")
        );
    }

    #[test]
    fn conflicting_imports_and_duplicate_registered_declarations_stay_unresolved() {
        let first = anchor("type:first", "one/src/lib.rs", "one", "crate");
        let second = anchor("type:second", "two/src/lib.rs", "two", "crate");
        let mut file = source(
            "consumer/src/lib.rs",
            "consumer",
            "crate",
            "use first_lib::Receipt as Alias;\nuse second_lib::Receipt as Alias;\nfn accept(value: Alias) {}\n",
        );
        file.extern_crates.insert("first_lib".into(), "one".into());
        file.extern_crates.insert("second_lib".into(), "two".into());

        let evidence = analyze(&[file.clone()], &[first.clone(), second], &first);
        assert_eq!(evidence.sites.len(), 1);
        assert!(!evidence.sites[0].confirmed);
        assert!(
            evidence.sites[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("conflicting imports"))
        );

        file.source = "use first_lib::Receipt as Alias;\nfn accept(value: Alias) {}\n".into();
        let duplicate = anchor("type:duplicate", "one/src/lib.rs", "one", "crate");
        let evidence = analyze(&[file], &[first.clone(), duplicate], &first);
        assert_eq!(evidence.sites.len(), 1);
        assert!(!evidence.sites[0].confirmed);
        assert!(
            evidence.sites[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("multiple registered"))
        );
    }

    #[test]
    fn trait_methods_keep_qualified_owners_and_unsupported_syntax_is_reported() {
        let target = anchor("type:receipt", "receipt/src/lib.rs", "receipt", "crate");
        let mut file = source(
            "consumer/src/lib.rs",
            "consumer",
            "crate",
            "use receipt_lib::Receipt;\n#[cfg(feature = \"import\")] use receipt_lib::Receipt as Conditional;\nfn conditional_import(value: Conditional) {}\ntrait Uses { #[cfg(feature = \"method\")] fn conditional(&self, value: Receipt); fn accept(&self, value: Receipt); }\nstruct Service;\nimpl Uses for Service { fn accept(&self, value: Receipt) { macro_rules! hidden { () => { Receipt }; } } }\n#[cfg(feature = \"optional\")] fn gated(value: Receipt) {}\n",
        );
        file.extern_crates
            .insert("receipt_lib".into(), "receipt".into());

        let evidence = analyze(&[file], std::slice::from_ref(&target), &target);

        assert!(evidence.sites.iter().any(|site| {
            site.confirmed && site.owner == "crate::Uses::accept" && site.role == Role::Accepts
        }));
        assert!(evidence.sites.iter().any(|site| {
            site.confirmed
                && site.owner == "crate::Uses for Service::accept"
                && site.role == Role::Accepts
        }));
        assert!(evidence.sites.iter().any(|site| {
            !site.confirmed && site.reason.as_deref() == Some("syntax is cfg-gated")
        }));
        assert!(evidence.sites.iter().any(|site| {
            !site.confirmed && site.reason.as_deref() == Some("import is cfg-gated")
        }));
        assert!(
            evidence
                .limits
                .iter()
                .any(|limit| limit.contains("rust_macro_body_unexpanded"))
        );
        assert!(
            evidence
                .limits
                .iter()
                .any(|limit| limit.contains("rust_inferred_uses_not_analyzed"))
        );
    }
}
