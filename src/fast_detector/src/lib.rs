use pyo3::prelude::*;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use ahash::AHasher;

#[pyclass]
struct EWMAState {
    mean: f64,
    var: f64,
}

#[pyclass]
pub struct FastBurstDetector {
    width: usize,
    depth: usize,
    table: Vec<Vec<u32>>,
    total: u32,
    alpha: f64,
    threshold: f64,
    freeze_on_alert: bool,
    per_key_state: HashMap<String, EWMAState>,
}

#[pymethods]
impl FastBurstDetector {
    #[new]
    #[pyo3(signature = (width=2000, depth=5, alpha=0.2, threshold=4.0, freeze_on_alert=true))]
    fn new(width: usize, depth: usize, alpha: f64, threshold: f64, freeze_on_alert: bool) -> Self {
        let table = vec![vec![0; width]; depth];
        FastBurstDetector {
            width,
            depth,
            table,
            total: 0,
            alpha,
            threshold,
            freeze_on_alert,
            per_key_state: HashMap::new(),
        }
    }

    fn _hash(&self, key: &str, i: usize) -> usize {
        let mut hasher = AHasher::default();
        i.hash(&mut hasher);
        key.hash(&mut hasher);
        (hasher.finish() as usize) % self.width
    }

    fn observe(&mut self, key: String, count: u32) -> (bool, f64, u32) {
        // Update CMS
        let mut est = u32::MAX;
        for i in 0..self.depth {
            let h = self._hash(&key, i);
            self.table[i][h] += count; // Add count to bucket
            if self.table[i][h] < est {
                est = self.table[i][h];
            }
        }
        self.total += count;

        // Perform EWMA Z-Score tracking
        let x_t = count as f64;
        let z: f64;

        let state = self.per_key_state.entry(key).or_insert(EWMAState {
            mean: 0.0,
            var: 1.0,
        });

        let prev_mean = state.mean;
        let prev_var = state.var;
        
        let mut var_capped = prev_var;
        if var_capped < 1e-9 {
            var_capped = 1e-9;
        }
        let std = var_capped.sqrt();
        
        if std > 0.0 {
            z = (x_t - prev_mean) / std;
        } else {
            z = 0.0;
        }

        let is_alert = z >= self.threshold;

        // Freeze baseline to avoid metric pollution
        if !(self.freeze_on_alert && is_alert) {
            state.mean = self.alpha * x_t + (1.0 - self.alpha) * prev_mean;
            let diff = x_t - prev_mean;
            state.var = self.alpha * (diff * diff) + (1.0 - self.alpha) * prev_var;
        }

        (is_alert, z, est)
    }
}

#[pymodule]
fn fast_detector(_py: Python, m: &PyModule) -> PyResult<()> {
    m.add_class::<FastBurstDetector>()?;
    Ok(())
}
