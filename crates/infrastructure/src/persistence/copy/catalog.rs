//! The target's schema, read from its own catalog: which tables to copy, in which
//! order, and what each column holds. A new migration needs no change here.

use super::{db_err, CopyEnd};
use ferrous_dns_domain::DomainError;
use std::collections::{BTreeMap, BTreeSet};

/// What a target column stores, which decides how a source value converts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColumnKind {
    Int,
    Real,
    Bool,
    Text,
    /// A PostgreSQL `timestamptz`. A SQLite target keeps timestamps as text.
    Time,
}

#[derive(Debug, Clone)]
pub(crate) struct Table {
    pub name: String,
    pub columns: Vec<(String, ColumnKind)>,
}

/// Tables each engine keeps for itself.
fn is_engine_table(name: &str) -> bool {
    name.starts_with("sqlite_") || name == "_sqlx_migrations"
}

/// Every table of the schema, parents before the tables that reference them.
pub(super) async fn tables(end: &mut impl CopyEnd) -> Result<Vec<Table>, DomainError> {
    let (names, references) = end
        .tables_and_references()
        .await
        .map_err(db_err("Failed to read the target's schema"))?;
    let names: BTreeSet<String> = names.into_iter().filter(|n| !is_engine_table(n)).collect();
    // Migrated, yet holding nothing the copy can see: it would copy nothing and call
    // it done.
    if names.is_empty() {
        return Err(DomainError::DatabaseError(
            "the target's migrated tables are not where the copy looks for them; check \
             its search_path"
                .to_string(),
        ));
    }
    let mut tables = Vec::with_capacity(names.len());
    for name in in_reference_order(&names, &references)? {
        let columns = end.columns(&name).await?;
        tables.push(Table { name, columns });
    }
    Ok(tables)
}

/// Kahn's sort, by name among the tables ready at each step, so the order is stable.
fn in_reference_order(
    names: &BTreeSet<String>,
    references: &[(String, String)],
) -> Result<Vec<String>, DomainError> {
    let mut parents: BTreeMap<&str, BTreeSet<&str>> = names
        .iter()
        .map(|n| (n.as_str(), BTreeSet::new()))
        .collect();
    for (child, parent) in references {
        // A table referencing itself is filled in one pass anyway.
        if child != parent && names.contains(parent) {
            if let Some(set) = parents.get_mut(child.as_str()) {
                set.insert(parent.as_str());
            }
        }
    }
    let mut order = Vec::with_capacity(names.len());
    while !parents.is_empty() {
        let ready: Vec<&str> = parents
            .iter()
            .filter(|(_, waiting_on)| waiting_on.is_empty())
            .map(|(name, _)| *name)
            .collect();
        if ready.is_empty() {
            return Err(DomainError::DatabaseError(format!(
                "the foreign keys between {:?} form a cycle",
                parents.keys().collect::<Vec<_>>()
            )));
        }
        for name in ready {
            parents.remove(name);
            for waiting_on in parents.values_mut() {
                waiting_on.remove(name);
            }
            order.push(name.to_string());
        }
    }
    Ok(order)
}
