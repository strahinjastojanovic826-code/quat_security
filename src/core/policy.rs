use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityPolicy {
    pub ram_threshold_elevated: u32, // e.g. 01
    pub ram_threshold_critical: u32,  // e.g. 10
    pub cpu_threshold_critical: u32,  // e.g. 10
    pub auto_lockdown_on_breach: bool,// e.g. 11
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            ram_threshold_elevated: 75,
            ram_threshold_critical: 90,
            cpu_threshold_critical: 85,
            auto_lockdown_on_breach: true,
        }
    }
}

impl SecurityPolicy {
    /// Loads policy from a simple `key=value` config file and validates thresholds.
    /// Falls back safely to `Self::default()` if the file is missing or invalid.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Self {
        let Ok(contents) = fs::read_to_string(path) else {
            return Self::default();
        };

        let mut policy = Self::default();

        for raw_line in contents.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }

            let Some((raw_key, raw_val)) = line.split_once('=').or_else(|| line.split_once(':'))
            else {
                return Self::default();
            };

            let key = raw_key.trim();
            let val = raw_val.trim();

            match key {
                "ram_threshold_elevated" => {
                    let Ok(v) = val.parse::<u32>() else {
                        return Self::default();
                    };
                    if v > 100 {
                        return Self::default();
                    }
                    policy.ram_threshold_elevated = v;
                }
                "ram_threshold_critical" => {
                    let Ok(v) = val.parse::<u32>() else {
                        return Self::default();
                    };
                    if v > 100 {
                        return Self::default();
                    }
                    policy.ram_threshold_critical = v;
                }
                "cpu_threshold_critical" => {
                    let Ok(v) = val.parse::<u32>() else {
                        return Self::default();
                    };
                    if v > 100 {
                        return Self::default();
                    }
                    policy.cpu_threshold_critical = v;
                }
                "auto_lockdown_on_breach" => {
                    let Ok(v) = val.parse::<bool>() else {
                        return Self::default();
                    };
                    policy.auto_lockdown_on_breach = v;
                }
                _ => return Self::default(),
            }
        }

        if policy.ram_threshold_elevated > policy.ram_threshold_critical {
            return Self::default();
        }

        policy
    }
}