use super::*;
use windows::{
    Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WS_POPUP},
    core::w,
};

struct TestWindow(HWND);

impl TestWindow {
    fn new() -> Self {
        Self(unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                w!("STATIC"),
                w!("Bytewarden isolated renderer regression"),
                WS_POPUP,
                0,
                0,
                640,
                480,
                None,
                None,
                None,
                None,
            )
            .unwrap()
        })
    }
}

impl Drop for TestWindow {
    fn drop(&mut self) {
        unsafe { DestroyWindow(self.0).unwrap() };
    }
}

fn path_scene() -> Scene {
    let mut builder = PathBuilder::fill();
    builder.move_to(point(px(10.), px(10.)));
    builder.line_to(point(px(80.), px(10.)));
    builder.line_to(point(px(80.), px(80.)));
    builder.line_to(point(px(10.), px(80.)));
    builder.close();
    let mut path = builder.build().unwrap();
    path.color = rgb(0xff0000).into();
    path.content_mask = ContentMask {
        bounds: Bounds::new(point(px(0.), px(0.)), size(px(640.), px(480.))),
    };
    let mut scene = Scene::default();
    scene.insert_primitive(path.scale(1.));
    scene.finish();
    assert_eq!(scene.paths.len(), 1);
    scene
}

fn assert_red_pixel(renderer: &mut DirectXRenderer, scene: &Scene) {
    // Present flips to the next back buffer. Read the production path passes
    // before Present so the sample comes from the freshly painted target.
    renderer.pre_draw().unwrap();
    renderer.draw_paths_to_intermediate(&scene.paths).unwrap();
    renderer.draw_paths_from_intermediate(&scene.paths).unwrap();
    unsafe {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        let target = renderer.resources.render_target.as_ref().unwrap();
        target.GetDesc(&mut desc);
        desc.Usage = D3D11_USAGE_STAGING;
        desc.BindFlags = 0;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        desc.MiscFlags = 0;
        let mut staging = None;
        renderer
            .devices
            .device
            .CreateTexture2D(&desc, None, Some(&mut staging))
            .unwrap();
        let staging = staging.unwrap();
        let context = &renderer.devices.device_context;
        context.CopyResource(&staging, target);
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        context
            .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
            .unwrap();
        let pixel = std::slice::from_raw_parts(
            mapped
                .pData
                .cast::<u8>()
                .add(20 * mapped.RowPitch as usize + 20 * 4),
            4,
        );
        let bgra = [pixel[0], pixel[1], pixel[2], pixel[3]];
        context.Unmap(&staging, 0);
        assert!(
            bgra[2] > 240 && bgra[1] < 10 && bgra[0] < 10 && bgra[3] > 240,
            "{bgra:?}"
        );
    }
}

#[::core::prelude::v1::test]
fn paths_allocate_on_first_use_release_and_recover_after_resize() {
    let window = TestWindow::new();
    let devices = DirectXDevices::new().unwrap();
    let mut renderer = DirectXRenderer::new(window.0, &devices, true).unwrap();
    assert!(renderer.resources.path_resources.is_none());
    renderer
        .resize(size(DevicePixels(200), DevicePixels(100)))
        .unwrap();
    renderer.draw(&Scene::default()).unwrap();
    assert!(renderer.resources.path_resources.is_none());

    let scene = path_scene();
    renderer.draw(&scene).unwrap();
    assert!(renderer.resources.path_resources.is_some());
    assert_red_pixel(&mut renderer, &scene);
    let texture = renderer
        .resources
        .path_resources
        .as_ref()
        .unwrap()
        .texture
        .clone();
    renderer.draw(&scene).unwrap();
    assert_eq!(
        renderer.resources.path_resources.as_ref().unwrap().texture,
        texture
    );
    drop(texture);

    renderer
        .resize(size(DevicePixels(420), DevicePixels(260)))
        .unwrap();
    assert!(renderer.resources.path_resources.is_none());
    renderer.draw(&scene).unwrap();
    let mut desc = D3D11_TEXTURE2D_DESC::default();
    unsafe {
        renderer
            .resources
            .path_resources
            .as_ref()
            .unwrap()
            .texture
            .GetDesc(&mut desc)
    };
    assert_eq!((desc.Width, desc.Height), (420, 260));
    assert_red_pixel(&mut renderer, &scene);

    renderer.draw(&Scene::default()).unwrap();
    assert!(renderer.resources.path_resources.is_none());
    renderer.draw(&scene).unwrap();
    assert_red_pixel(&mut renderer, &scene);
    renderer.handle_device_lost_impl(&devices).unwrap();
    assert!(renderer.resources.path_resources.is_none());
    renderer.draw(&scene).unwrap();
    assert_red_pixel(&mut renderer, &scene);
    renderer.draw(&Scene::default()).unwrap();
    assert!(renderer.resources.path_resources.is_none());
}

#[::core::prelude::v1::test]
fn draw_recreates_released_render_target_at_the_same_size() {
    let window = TestWindow::new();
    let devices = DirectXDevices::new().unwrap();
    let mut renderer = DirectXRenderer::new(window.0, &devices, true).unwrap();
    renderer.resources.release_targets();
    renderer.draw(&Scene::default()).unwrap();
    assert!(renderer.resources.render_target.is_some());
    assert!(renderer.resources.render_target_view[0].is_some());
}

#[::core::prelude::v1::test]
fn background_trim_shrinks_swap_chain_and_restores_full_resolution_on_draw() {
    let window = TestWindow::new();
    let devices = DirectXDevices::new().unwrap();
    let mut renderer = DirectXRenderer::new(window.0, &devices, true).unwrap();
    renderer
        .resize(size(DevicePixels(640), DevicePixels(480)))
        .unwrap();
    let scene = path_scene();
    renderer.draw(&scene).unwrap();
    assert!(renderer.resources.path_resources.is_some());

    renderer.trim_for_background(true);
    assert!(renderer.resources.render_target.is_none());
    assert!(renderer.resources.path_resources.is_none());
    assert!(renderer.resources.swap_chain_trimmed);
    assert_eq!(
        (renderer.resources.width, renderer.resources.height),
        (640, 480)
    );

    let trimmed_buf: ID3D11Texture2D = unsafe {
        renderer
            .resources
            .swap_chain
            .as_ref()
            .unwrap()
            .GetBuffer(0)
            .unwrap()
    };
    let mut trimmed_desc = D3D11_TEXTURE2D_DESC::default();
    unsafe { trimmed_buf.GetDesc(&mut trimmed_desc) };
    assert_eq!((trimmed_desc.Width, trimmed_desc.Height), (1, 1));
    drop(trimmed_buf);

    renderer.draw(&scene).unwrap();
    assert!(!renderer.resources.swap_chain_trimmed);
    assert!(renderer.resources.render_target.is_some());
    let mut restored_desc = D3D11_TEXTURE2D_DESC::default();
    unsafe {
        renderer
            .resources
            .render_target
            .as_ref()
            .unwrap()
            .GetDesc(&mut restored_desc)
    };
    assert_eq!((restored_desc.Width, restored_desc.Height), (640, 480));
    assert_red_pixel(&mut renderer, &scene);
}
