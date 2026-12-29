//! Coleta de dados: ETW, contadores, processos e hardware.

pub mod hardware;
pub mod kernel_trace;
pub mod models;
mod network;
mod pdh;
pub mod process_details;
pub mod process_list;
pub mod sampler;
mod temperatures;
mod wmi_query;
