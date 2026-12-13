#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod archive;
mod compress;
mod crypto;
#[cfg(target_os = "windows")]
mod dialogs;
mod formats;
#[cfg(target_os = "windows")]
mod shell;
#[cfg(target_os = "windows")]
mod winrar_ui;

use compress::CompressionLevel;
use formats::CreateFormat;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub enum LaunchMode {
    Normal,
    OpenArchive(PathBuf),
    PackUi(Vec<PathBuf>),
    QuickPack {
        inputs: Vec<PathBuf>,
        format: CreateFormat,
        level: CompressionLevel,
    },
    ExtractHere(PathBuf),
    ExtractFolder(PathBuf),
    VerifyArchive(PathBuf),
}

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

    #[cfg(target_os = "windows")]
    if let Some(first) = args.first().and_then(|a| a.to_str()) {
        if first == "--register-shell" {
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(_) => std::process::exit(1),
            };
            if shell::register_shell_integration(&exe).is_err() {
                std::process::exit(1);
            }
            return;
        }
        if first == "--unregister-shell" {
            if shell::unregister_shell_integration().is_err() {
                std::process::exit(1);
            }
            return;
        }
    }

    let mode = parse_launch_mode(&args);

    #[cfg(target_os = "windows")]
    winrar_ui::run(mode);
}

fn parse_launch_mode(args: &[std::ffi::OsString]) -> LaunchMode {
    let Some(first_str) = args.first().and_then(|s| s.to_str()) else {
        return LaunchMode::Normal;
    };

    let rest_paths: Vec<PathBuf> = args
        .iter()
        .skip(1)
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect();

    match first_str {
        "--open" => match rest_paths.into_iter().next() {
            Some(p) => LaunchMode::OpenArchive(p),
            None => LaunchMode::Normal,
        },
        "--pack-ui" => {
            if rest_paths.is_empty() {
                LaunchMode::Normal
            } else {
                LaunchMode::PackUi(rest_paths)
            }
        }
        "--quick-pack" => {
            if rest_paths.is_empty() {
                LaunchMode::Normal
            } else {
                LaunchMode::QuickPack {
                    inputs: rest_paths,
                    format: CreateFormat::Ugr,
                    level: CompressionLevel::Normal,
                }
            }
        }
        "--quick-pack-max" => {
            if rest_paths.is_empty() {
                LaunchMode::Normal
            } else {
                LaunchMode::QuickPack {
                    inputs: rest_paths,
                    format: CreateFormat::Ugr,
                    level: CompressionLevel::Max,
                }
            }
        }
        "--quick-pack-zip" => {
            if rest_paths.is_empty() {
                LaunchMode::Normal
            } else {
                LaunchMode::QuickPack {
                    inputs: rest_paths,
                    format: CreateFormat::Zip,
                    level: CompressionLevel::Normal,
                }
            }
        }
        "--extract-here" => match rest_paths.into_iter().next() {
            Some(p) => LaunchMode::ExtractHere(p),
            None => LaunchMode::Normal,
        },
        "--extract-folder" => match rest_paths.into_iter().next() {
            Some(p) => LaunchMode::ExtractFolder(p),
            None => LaunchMode::Normal,
        },
        "--verify" => match rest_paths.into_iter().next() {
            Some(p) => LaunchMode::VerifyArchive(p),
            None => LaunchMode::Normal,
        },
        _ => {
            let paths: Vec<PathBuf> = args
                .iter()
                .map(PathBuf::from)
                .filter(|p| p.exists())
                .collect();
            if paths.len() == 1 && formats::is_supported_archive(&paths[0]) {
                LaunchMode::OpenArchive(paths[0].clone())
            } else if !paths.is_empty() {
                LaunchMode::PackUi(paths)
            } else {
                LaunchMode::Normal
            }
        }
    }
}
