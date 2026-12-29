use std::collections::HashMap;

use wmi::{Variant, WMIConnection};

pub const CIMV2: &str = r"ROOT\CIMV2";
pub const STORAGE: &str = r"ROOT\Microsoft\Windows\Storage";

/// Um objeto retornado pelo WMI.
pub struct Item(HashMap<String, Variant>);

impl Item {
    pub fn text(&self, property: &str) -> String {
        match self.0.get(property) {
            Some(Variant::String(s)) => s.trim().to_string(),
            Some(_) => self.integer(property).map(|n| n.to_string()).unwrap_or_default(),
            None => String::new(),
        }
    }

    pub fn number(&self, property: &str) -> f64 {
        self.integer(property).unwrap_or(0) as f64
    }

    /// O WMI entrega inteiros de 64 bits como texto.
    pub fn integer(&self, property: &str) -> Option<i64> {
        match self.0.get(property)? {
            Variant::I1(n) => Some((*n).into()),
            Variant::I2(n) => Some((*n).into()),
            Variant::I4(n) => Some((*n).into()),
            Variant::I8(n) => Some(*n),
            Variant::UI1(n) => Some((*n).into()),
            Variant::UI2(n) => Some((*n).into()),
            Variant::UI4(n) => Some((*n).into()),
            Variant::UI8(n) => i64::try_from(*n).ok(),
            Variant::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
}

/// Sem WMI, o app segue sem esses dados: por isso o erro pode ser ignorado por quem chama.
pub fn query(namespace: &str, query: &str) -> Result<Vec<Item>, wmi::WMIError> {
    let connection = WMIConnection::with_namespace_path(namespace)?;
    let items: Vec<HashMap<String, Variant>> = connection.raw_query(query)?;
    Ok(items.into_iter().map(Item).collect())
}
