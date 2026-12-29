//! Temperaturas que o Windows fornece sem administrador e sem driver próprio: discos e GPUs.
//! A da CPU exige acesso a registradores por um driver de kernel e por isso não é lida.

use std::ffi::c_void;

use windows::Wdk::Graphics::Direct3D::*;
use windows::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows::Win32::System::IO::DeviceIoControl;
use windows::core::HSTRING;

use crate::win::{OwnedHandle, from_wide};

const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x2D1400;

pub fn read_disk(number: i32) -> Option<f64> {
    let name = HSTRING::from(format!(r"\\.\PhysicalDrive{number}"));
    // Acesso 0 basta para consultar propriedades e dispensa administrador.
    let disk = unsafe {
        CreateFileW(&name, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, Default::default(), None)
    };
    let disk = OwnedHandle(disk.ok()?);
    read_disk_property(&disk).or_else(|| read_nvme_health_log(&disk))
}

/// Consulta uma propriedade do disco e retorna quantos bytes de `output` foram preenchidos.
fn query_property(disk: &OwnedHandle, input: &[u8], output: &mut [u8]) -> Option<usize> {
    let mut returned = 0;
    // SAFETY: os tamanhos informados são os dos próprios slices.
    unsafe {
        DeviceIoControl(
            disk.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(input.as_ptr().cast()),
            input.len() as u32,
            Some(output.as_mut_ptr().cast()),
            output.len() as u32,
            Some(&mut returned),
            None,
        )
    }
    .ok()?;
    Some(returned as usize)
}

fn read_disk_property(disk: &OwnedHandle) -> Option<f64> {
    let mut query = [0u8; 12];
    query[..4].copy_from_slice(&52u32.to_le_bytes()); // StorageDeviceTemperatureProperty
    let mut output = [0u8; 512];
    let returned = query_property(disk, &query, &mut output)?;
    let sensors = u16::from_le_bytes([output[12], output[13]]);
    if returned < 28 || sensors == 0 {
        return None;
    }
    plausible(i16::from_le_bytes([output[26], output[27]]).into())
}

fn read_nvme_health_log(disk: &OwnedHandle) -> Option<f64> {
    const HEADER: usize = 8;
    const PROTOCOL_DATA: usize = 40;
    const LOG_SIZE: usize = 512;
    let mut input = [0u8; HEADER + PROTOCOL_DATA + LOG_SIZE];
    let mut put = |offset: usize, value: u32| input[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    put(0, 50); // StorageDeviceProtocolSpecificProperty
    put(HEADER, 3); // ProtocolTypeNvme
    put(HEADER + 4, 2); // NVMeDataTypeLogPage
    put(HEADER + 8, 2); // página SMART / Health Information
    put(HEADER + 16, PROTOCOL_DATA as u32);
    put(HEADER + 20, LOG_SIZE as u32);
    let mut output = input;
    if query_property(disk, &input, &mut output)? < HEADER + PROTOCOL_DATA + 3 {
        return None;
    }
    // Bytes 1 e 2 do log: temperatura composta, em kelvin.
    let start = HEADER + PROTOCOL_DATA + 1;
    plausible(f64::from(u16::from_le_bytes([output[start], output[start + 1]])) - 273.0)
}

/// Pares (nome do adaptador, temperatura).
pub fn read_gpus() -> Vec<(String, f64)> {
    let mut result = Vec::new();
    unsafe {
        let mut args = D3DKMT_ENUMADAPTERS2::default();
        if D3DKMTEnumAdapters2(&mut args).is_err() || args.NumAdapters == 0 {
            return result;
        }
        let mut adapters = vec![D3DKMT_ADAPTERINFO::default(); args.NumAdapters as usize];
        args.pAdapters = adapters.as_mut_ptr();
        if D3DKMTEnumAdapters2(&mut args).is_err() {
            return result;
        }
        for adapter in adapters.iter().take(args.NumAdapters as usize) {
            let mut perf = D3DKMT_ADAPTER_PERFDATA::default();
            let mut registry = D3DKMT_ADAPTERREGISTRYINFO::default();
            if query_adapter(adapter.hAdapter, KMTQAITYPE_ADAPTERPERFDATA, &mut perf)
                && query_adapter(adapter.hAdapter, KMTQAITYPE_ADAPTERREGISTRYINFO, &mut registry)
            {
                let name = from_wide(&{ registry.AdapterString });
                // A temperatura vem em décimos de grau.
                if let (false, Some(celsius)) = (name.is_empty(), plausible(f64::from(perf.Temperature) / 10.0)) {
                    result.push((name, celsius));
                }
            }
            let _ = D3DKMTCloseAdapter(&D3DKMT_CLOSEADAPTER { hAdapter: adapter.hAdapter });
        }
    }
    result
}

/// `T` precisa ser a estrutura correspondente a `kind`.
unsafe fn query_adapter<T>(adapter: u32, kind: KMTQUERYADAPTERINFOTYPE, data: &mut T) -> bool {
    let mut args = D3DKMT_QUERYADAPTERINFO {
        hAdapter: adapter,
        Type: kind,
        pPrivateDriverData: (data as *mut T).cast::<c_void>(),
        PrivateDriverDataSize: size_of::<T>() as u32,
    };
    unsafe { D3DKMTQueryAdapterInfo(&mut args) }.is_ok()
}

/// Sensores ausentes costumam devolver 0 ou valores absurdos.
fn plausible(celsius: f64) -> Option<f64> {
    (celsius > 0.0 && celsius < 130.0).then_some(celsius)
}
