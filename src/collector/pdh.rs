use std::collections::HashMap;

use windows::Win32::System::Performance::*;
use windows::core::{HSTRING, PCWSTR};

/// PDH_FMT_NOCAP100: não limita os percentuais a 100.
const FORMAT_NO_CAP_100: u32 = 0x8000;

/// Contadores de desempenho via PDH. Usa nomes em inglês (PdhAddEnglishCounter),
/// que funcionam em qualquer idioma do Windows.
pub struct Pdh {
    query: PDH_HQUERY,
    counters: HashMap<&'static str, PDH_HCOUNTER>,
}

impl Pdh {
    pub fn new(paths: &[&'static str]) -> Self {
        let mut pdh = Self { query: PDH_HQUERY::default(), counters: HashMap::new() };
        unsafe {
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut pdh.query) != 0 {
                return pdh;
            }
            // Contador inexistente (ex.: máquina sem GPU) é ignorado e lido como vazio.
            for &path in paths {
                let mut counter = PDH_HCOUNTER::default();
                if PdhAddEnglishCounterW(pdh.query, &HSTRING::from(path), 0, &mut counter) == 0 {
                    pdh.counters.insert(path, counter);
                }
            }
        }
        pdh.collect();
        pdh
    }

    pub fn collect(&self) {
        // SAFETY: uma consulta inválida só faz a função retornar erro.
        unsafe { PdhCollectQueryData(self.query) };
    }

    /// Pares (instância, valor).
    pub fn read(&self, path: &str) -> Vec<(String, f64)> {
        let Some(&counter) = self.counters.get(path) else { return Vec::new() };
        let format = PDH_FMT(PDH_FMT_DOUBLE.0 | FORMAT_NO_CAP_100);
        let (mut size, mut count) = (0u32, 0u32);
        unsafe {
            if PdhGetFormattedCounterArrayW(counter, format, &mut size, &mut count, None) != PDH_MORE_DATA {
                return Vec::new();
            }
            // Vec de itens para garantir o alinhamento; os textos ficam depois deles, no mesmo bloco.
            let capacity = (size as usize).div_ceil(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>());
            let mut buffer = vec![PDH_FMT_COUNTERVALUE_ITEM_W::default(); capacity];
            if PdhGetFormattedCounterArrayW(counter, format, &mut size, &mut count, Some(buffer.as_mut_ptr())) != 0 {
                return Vec::new();
            }
            buffer
                .iter()
                .take(count as usize)
                .filter(|item| item.FmtValue.CStatus <= 1) // PDH_CSTATUS_VALID_DATA ou NEW_DATA
                .map(|item| (item.szName.to_string().unwrap_or_default(), item.FmtValue.Anonymous.doubleValue))
                .collect()
        }
    }

    pub fn read_single(&self, path: &str) -> f64 {
        self.read(path).first().map_or(0.0, |x| x.1)
    }
}

impl Drop for Pdh {
    fn drop(&mut self) {
        unsafe { PdhCloseQuery(self.query) };
    }
}
