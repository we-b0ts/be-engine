//! Literal and parameter slots for direct single-row assignments.
use super::*;

#[derive(Debug)]
pub struct PointWrite {
    pub database: String,
    pub table: String,
    /// Empty for INSERT, whose key must be selected from its column list.
    pub predicates: BTreeMap<String, usize>,
    pub values: BTreeMap<String, usize>,
}

impl PointWrite {
    pub(super) fn retained_bytes(&self) -> usize {
        self.database.capacity()
            + self.table.capacity()
            + self
                .predicates
                .keys()
                .chain(self.values.keys())
                .map(|name| 96 + name.capacity())
                .sum::<usize>()
    }
}

fn equalities(
    expr: &Expr,
    tables: &[Relation],
    db: Option<&str>,
    keys: &mut BTreeMap<String, usize>,
) -> Option<()> {
    match expr {
        Expr::Nested(expr) => equalities(expr, tables, db, keys),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            equalities(left, tables, db, keys)?;
            equalities(right, tables, db, keys)
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } => {
            let (field, index) = column(left, tables, db)
                .zip(slot(right))
                .or_else(|| column(right, tables, db).zip(slot(left)))?;
            (keys.len() < 16
                && keys
                    .insert(field.column.to_ascii_lowercase(), index)
                    .is_none())
            .then_some(())
        }
        _ => None,
    }
}

pub(super) fn resolve(
    statement: &Statement,
    tables: &[Relation],
    db: Option<&str>,
) -> Option<PointWrite> {
    let [table] = tables else { return None };
    let mut predicates = BTreeMap::new();
    let mut values = BTreeMap::new();
    let mut add = |target: &ObjectName, value: &Expr| {
        let field = field(&name(target)?, tables, db)?
            .column
            .to_ascii_lowercase();
        (values.insert(field, slot(value)?).is_none()).then_some(())
    };
    match statement {
        Statement::Update(update)
            if update.from.is_none() && update.table.joins.is_empty() && update.limit.is_none() =>
        {
            equalities(update.selection.as_ref()?, tables, db, &mut predicates)?;
            for assignment in &update.assignments {
                let AssignmentTarget::ColumnName(target) = &assignment.target else {
                    return None;
                };
                add(target, &assignment.value)?;
            }
            if predicates.keys().any(|key| values.contains_key(key)) {
                return None;
            }
        }
        Statement::Insert(insert)
            if insert.on.is_none() && !insert.replace_into && !insert.ignore =>
        {
            if let Some(source) = &insert.source {
                let SetExpr::Values(rows) = source.body.as_ref() else {
                    return None;
                };
                let [row] = rows.rows.as_slice() else {
                    return None;
                };
                if row.len() != insert.columns.len() {
                    return None;
                }
                for (target, value) in insert.columns.iter().zip(row.iter()) {
                    add(target, value)?;
                }
            } else {
                for assignment in &insert.assignments {
                    let AssignmentTarget::ColumnName(target) = &assignment.target else {
                        return None;
                    };
                    add(target, &assignment.value)?;
                }
            }
        }
        _ => return None,
    }
    (!values.is_empty()).then_some(PointWrite {
        database: table.database.as_deref().or(db)?.to_owned(),
        table: table.table.clone(),
        predicates,
        values,
    })
}
