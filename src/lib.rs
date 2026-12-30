//! WinSweeper 核心库：规则库、匹配、安全校验、扫描与清理。

pub mod clean;
pub mod cli;
pub mod csv;
pub mod glob;
pub mod model;
pub mod pending;
pub mod plan;
pub mod report;
pub mod rules;
pub mod runner;
pub mod safety;
pub mod scan;
pub mod selection;
pub mod shellmatch;
pub mod startup;

#[cfg(windows)]
pub mod windows;
