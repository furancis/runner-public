//! Explicit resource allowances, independent of process-tree ownership.
//! Missing fields retain defaults; null deliberately removes only that local limit.
use crate::Result;
use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ProcessLimits {
    pub memory_mib: Option<usize>,
    pub process_limit: Option<u32>,
}
impl ProcessLimits {
    /// Owner configuration uses zero for no local ceiling.
    /// Explicit nonzero configurations retain their requested limits.
    pub fn configured(memory_mib: usize, process_limit: u32) -> Result<Self> {
        let value = Self {
            memory_mib: (memory_mib != 0).then_some(memory_mib),
            process_limit: (process_limit != 0).then_some(process_limit),
        };
        value.validate()?;
        Ok(value)
    }
    pub fn from_operation(operation: &Value) -> Result<Self> {
        Self::overlay(operation.get("process_limits"), Self::default())
    }
    pub fn overlay(value: Option<&Value>, defaults: Self) -> Result<Self> {
        let Some(value) = value else { defaults.validate()?; return Ok(defaults); };
        let object = value.as_object().ok_or("process_limits_must_be_object")?;
        if object.keys().any(|k| k != "memory_mib" && k != "process_limit") {
            return Err("unknown_process_limit_field".into());
        }
        let mut result = defaults;
        if let Some(memory) = object.get("memory_mib") {
            result.memory_mib = if memory.is_null() { None } else {
                let n = memory.as_u64().filter(|n| *n > 0).ok_or("invalid_process_memory_mib")?;
                Some(usize::try_from(n).map_err(|_| "process_memory_overflow")?)
            };
        }
        if let Some(processes) = object.get("process_limit") {
            result.process_limit = if processes.is_null() { None } else {
                let n = processes.as_u64().filter(|n| *n > 0).ok_or("invalid_process_count_limit")?;
                Some(u32::try_from(n).map_err(|_| "process_count_limit_overflow")?)
            };
        }
        result.validate()?;
        Ok(result)
    }
    pub fn validate(self) -> Result<()> {
        if self.memory_mib == Some(0) || self.process_limit == Some(0) {
            return Err("zero_process_limit_requires_explicit_null".into());
        }
        self.memory_bytes()?;
        Ok(())
    }
    pub fn memory_bytes(self) -> Result<Option<usize>> {
        self.memory_mib.map(|n| n.checked_mul(1024 * 1024)
            .ok_or_else(|| "process_memory_overflow".to_string())).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn missing_fields_keep_defaults_but_null_is_explicit_measurement() {
        assert_eq!(ProcessLimits::from_operation(&json!({})).unwrap(), ProcessLimits::default());
        assert_eq!(ProcessLimits::from_operation(&json!({"process_limits":{}})).unwrap(), ProcessLimits::default());
        let measured = ProcessLimits::from_operation(&json!({"process_limits":{"memory_mib":null}})).unwrap();
        assert_eq!(measured.memory_mib, None);
        assert_eq!(measured.process_limit, None);
        let explicit=ProcessLimits { memory_mib:Some(256),process_limit:Some(4) };
        assert_eq!(ProcessLimits::overlay(Some(&json!({})),explicit).unwrap(),explicit);
        assert_eq!(ProcessLimits::overlay(Some(&json!({"memory_mib":null})),explicit).unwrap(),
            ProcessLimits { memory_mib:None,process_limit:Some(4) });
        assert_eq!(ProcessLimits::overlay(Some(&json!({"process_limit":null})), measured).unwrap(),
            ProcessLimits { memory_mib:None, process_limit:None });
    }
    #[test]
    fn explicit_large_workloads_are_not_silently_clamped() {
        let limits = ProcessLimits::from_operation(&json!({"process_limits":{"memory_mib":12288,"process_limit":96}})).unwrap();
        assert_eq!(limits.memory_bytes().unwrap(), Some(12 * 1024 * 1024 * 1024));
        assert_eq!(limits.process_limit, Some(96));
        assert_eq!(ProcessLimits::configured(0,0).unwrap(), ProcessLimits { memory_mib:None, process_limit:None });
        assert_eq!(ProcessLimits::configured(8192,64).unwrap().memory_mib, Some(8192));
    }
    #[test]
    fn ambiguous_and_unsupported_limits_are_rejected_not_ignored() {
        for value in [json!(null),json!(false),json!(2),json!([]),json!({"memory_mb":3})] {
            assert!(ProcessLimits::overlay(Some(&value), ProcessLimits::default()).is_err(), "{value}");
        }
        for key in ["memory_mib", "process_limit"] {
            for bad in [json!(0),json!(-1),json!(1.5),json!(true),json!("8192"),json!([])] {
                let mut object = json!({}); object[key] = bad;
                assert!(ProcessLimits::overlay(Some(&object), ProcessLimits::default()).is_err(), "{object}");
            }
        }
        assert!(ProcessLimits::from_operation(&json!({"process_limits":{"memory_mib":u64::MAX}})).is_err());
        assert!(ProcessLimits::from_operation(&json!({"process_limits":{"process_limit":u64::MAX}})).is_err());
    }
    #[test]
    fn resolved_policy_round_trips_without_losing_explicit_nulls() {
        let original = ProcessLimits { memory_mib:None, process_limit:Some(64) };
        let wire = serde_json::to_value(original).unwrap();
        assert!(wire["memory_mib"].is_null());
        assert_eq!(ProcessLimits::overlay(Some(&wire), ProcessLimits::default()).unwrap(), original);
    }
}
