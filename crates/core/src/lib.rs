#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Core RAPL bitfield math, CPU model detection, and process path matching.
//!
//! Kept strictly integer-only (`no_std`, no `f32`/`f64`) so x86_64 kernel builds
//! do not emit SSE/XMM instructions without saving extended processor state.

pub mod cpu_model;
pub mod matcher;
pub mod rapl;
