use super::*;
use std::{ffi::c_void, time::Duration};

#[link(name = "psapi")]
unsafe extern "system" {
    fn GetProcessMemoryInfo(process: *mut c_void, counters: *mut Counters, length: u32) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
}

#[repr(C)]
#[derive(Default)]
struct Counters {
    length: u32,
    faults: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged_pool: usize,
    quota_paged_pool: usize,
    quota_peak_non_paged_pool: usize,
    quota_non_paged_pool: usize,
    pagefile: usize,
    peak_pagefile: usize,
    private_usage: usize,
}

fn sample(label: &str, width: f32, height: f32, scale: f32) {
    let mut stats = Counters::default();
    let len = std::mem::size_of::<Counters>() as u32;
    assert_ne!(
        unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut stats, len) },
        0
    );
    let mib = |bytes: usize| bytes as f64 / (1024. * 1024.);
    let result = format!(
        "{label} private={:.2} working={:.2} peak_private={:.2} peak_working={:.2} width={width:.0} height={height:.0} scale={scale:.2}",
        mib(stats.private_usage),
        mib(stats.working_set),
        mib(stats.peak_pagefile),
        mib(stats.peak_working_set)
    );
    println!("{result}");
    use std::io::Write;
    let path = std::env::var_os("BYTEWARDEN_PROBE_LOG").unwrap();
    writeln!(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap(),
        "{result}"
    )
    .unwrap();
}

#[test]
#[ignore = "isolated native memory probe"]
fn native_auth_memory_probe() {
    assert!(std::env::var_os("BYTEWARDEN_PROBE_LOG").is_some());
    Application::new().run(|cx| {
        let bounds = Bounds::centered(None, size(px(1260.), px(780.)), cx);
        let window = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                |w, cx| cx.new(|cx| VaultPreview::new(w, cx)),
            )
            .unwrap();
        let clock = cx.background_executor().clone();
        cx.spawn(async move |app: &mut gpui::AsyncApp| {
            for phase in 0..5 {
                clock.timer(Duration::from_secs(3)).await;
                window
                    .update(app, |view, w, cx| {
                        let label = [
                            "welcome",
                            "password-empty",
                            "password-filled",
                            "password-busy",
                            "password-settled",
                        ][phase];
                        let sz = w.viewport_size();
                        sample(
                            label,
                            f32::from(sz.width),
                            f32::from(sz.height),
                            w.scale_factor(),
                        );
                        match phase {
                            0 => view.client.form = Some(Form::Unlock),
                            1 => view.client.set_probe_password(cx),
                            2 => view.client.busy = Some("正在离线解锁"),
                            3 => view.client.busy = None,
                            _ => {
                                w.remove_window();
                                cx.quit();
                            }
                        }
                        cx.notify();
                    })
                    .unwrap();
            }
        })
        .detach();
    });
}
