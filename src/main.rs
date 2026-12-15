use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use winit::application::ApplicationHandler;
use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, EventLoop, EventLoopProxy};
use winit::keyboard::{KeyCode, ModifiersState, PhysicalKey};
use winit::window::{Window, WindowId};

use raritan_kvm_client::net::{self, Connect, Shared, Source};
use raritan_kvm_client::{keymap, protocol, vmedia};

const USAGE: &str = "\
usage:
  raritan-kvm-client HOST[:PORT] --user USER [--target PORT]
  raritan-kvm-client --replay STREAM_FILE

options:
  --user USER        KVM account (password from $KXII_PASSWORD, or prompted)
  --target PORT      KVM port to open, by name or id (P_...); required if
                     the KVM has more than one
  --control-port N   XML login port (default 5000)
  --size WxH         initial framebuffer size (default 1024x768)
  --no-tls           no TLS on either port (for relays/testing)
  --debug            hex-dump the login traffic (password masked) and the
                     start of the console stream
  --iso FILE         serve an ISO image to the target as a virtual CD-ROM
  --image FILE       serve a raw disk image as a virtual USB drive (read-only)
  --vm-write         let the target write to the --image file
                     In the window, Cmd+Ctrl+E ejects the image and Cmd+Ctrl+I
                     (re-)inserts it; replacing the file re-inserts it too.
  --skip-handshake   assume the console stream is already past the handshake
                     (no login; for relays)
  --replay FILE      decode a captured server->client stream instead of connecting
  --mcp ADDR         serve MCP tools (screenshot, click, type, ...) for agents
                     at http://ADDR/mcp; a bare port means 127.0.0.1:PORT.
                     There is no authentication: keep it on localhost
  --headless         no window (use with --mcp)";

#[derive(Debug)]
enum UserEvent {
    Redraw,
    /// Connection state for the title bar.
    Status(String),
    NetDone(String),
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut target = None;
    let mut replay = None;
    let mut tls = true;
    let mut skip_handshake = false;
    let mut debug = false;
    let mut user = None;
    let mut target_port = None;
    let mut control_port = 5000u16;
    let (mut w, mut h) = (1024u32, 768u32);
    let mut media: Option<(String, bool)> = None;
    let (vm_tx, vm_rx) = mpsc::channel();
    let mut vm_write = false;
    let mut mcp: Option<String> = None;
    let mut headless = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--replay" => replay = Some(args.next().context("--replay needs a file")?),
            "--no-tls" => tls = false,
            "--skip-handshake" => skip_handshake = true,
            "--debug" => debug = true,
            "--iso" => media = Some((args.next().context("--iso needs a file")?, true)),
            "--image" => media = Some((args.next().context("--image needs a file")?, false)),
            "--vm-write" => vm_write = true,
            "--mcp" => mcp = Some(args.next().context("--mcp needs an address or port")?),
            "--headless" => headless = true,
            "--user" => user = Some(args.next().context("--user needs a name")?),
            "--target" => target_port = Some(args.next().context("--target needs a port")?),
            "--control-port" => control_port = args.next().context("--control-port needs N")?.parse()?,
            "--size" => {
                let s = args.next().context("--size needs WxH")?;
                let (a, b) = s.split_once('x').context("--size needs WxH")?;
                (w, h) = (a.parse()?, b.parse()?);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            s if !s.starts_with('-') && target.is_none() => target = Some(s.to_string()),
            s => bail!("unknown argument {s}\n{USAGE}"),
        }
    }
    let source = match (replay, target) {
        (Some(path), _) => Source::Replay { path },
        (None, Some(t)) => {
            let (host, console_port) = match t.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().context("bad port")?),
                None => (t, 443),
            };
            let (user, password) = if skip_handshake {
                (String::new(), String::new())
            } else {
                let user = user.context("--user is required")?;
                let password = match std::env::var("KXII_PASSWORD") {
                    Ok(p) => p,
                    Err(_) => rpassword::prompt_password(format!("Password for {user}@{host}: "))?,
                };
                (user, password)
            };
            Source::Connect(Connect {
                host,
                console_port,
                control_port,
                tls,
                user,
                password,
                target: target_port,
                skip_handshake,
                debug,
                media: match media {
                    Some((path, cdrom)) => {
                        Some((raritan_kvm_client::image::Image::open(&path, cdrom, vm_write)?, vm_rx))
                    }
                    None => None,
                },
            })
        }
        (None, None) => bail!("{USAGE}"),
    };

    let shared = Arc::new(Shared::new(w, h));
    let (key_tx, key_rx) = mpsc::channel();

    if let Some(addr) = &mcp {
        let listener = raritan_kvm_client::mcp_http::bind(addr)?;
        let host = raritan_kvm_client::mcp_http::NativeHost { shared: shared.clone(), input: key_tx.clone() };
        std::thread::spawn(move || raritan_kvm_client::mcp_http::serve(listener, host));
    } else if headless {
        bail!("--headless needs --mcp, or nothing could see the screen");
    }
    if headless {
        let status = Box::new(|s: String| eprintln!("status: {s}"));
        return net::run(source, shared, key_rx, Box::new(|| {}), status);
    }

    let event_loop = EventLoop::<UserEvent>::with_user_event().build()?;
    let proxy = event_loop.create_proxy();

    {
        let shared = shared.clone();
        let wake_proxy = proxy.clone();
        let status_proxy = proxy.clone();
        let done_proxy = proxy.clone();
        std::thread::spawn(move || {
            let wake = Box::new(move || {
                let _ = wake_proxy.send_event(UserEvent::Redraw);
            });
            let status = Box::new(move |s: String| {
                let _ = status_proxy.send_event(UserEvent::Status(s));
            });
            let msg = match net::run(source, shared, key_rx, wake, status) {
                Ok(()) => "session ended".to_string(),
                Err(e) => format!("{e:#}"),
            };
            let _ = done_proxy.send_event(UserEvent::NetDone(msg));
        });
    }

    let mut app = App {
        shared,
        keys: key_tx,
        held: BTreeSet::new(),
        gfx: None,
        _proxy: proxy,
        pointer: None,
        buttons: 0,
        vm: vm_tx,
        mods: ModifiersState::empty(),
        scroll_px: 0.0,
    };
    event_loop.run_app(&mut app)?;
    Ok(())
}

struct App {
    shared: Arc<Shared>,
    /// Client messages (keys, pointer) for the network thread.
    keys: Sender<Vec<u8>>,
    held: BTreeSet<u8>,
    gfx: Option<Gfx>,
    _proxy: EventLoopProxy<UserEvent>,
    /// Last pointer position in framebuffer pixels, if over the picture.
    pointer: Option<(u16, u16)>,
    buttons: u8,
    /// Eject / re-insert requests for the virtual media session.
    vm: Sender<vmedia::Command>,
    mods: ModifiersState,
    /// Trackpad scroll accumulated toward the next wheel notch.
    scroll_px: f64,
}

impl App {
    fn release_all(&mut self) {
        for k in std::mem::take(&mut self.held) {
            let _ = self.keys.send(protocol::key_message(k, false).to_vec());
        }
        if self.buttons != 0 {
            self.buttons = 0;
            self.send_pointer(0);
        }
    }

    fn send_pointer(&self, wheel: i16) {
        if let Some((x, y)) = self.pointer {
            let _ = self.keys.send(protocol::pointer_event(x, y, wheel, self.buttons).to_vec());
        }
    }

    /// Window position (physical pixels) -> framebuffer pixel, undoing the
    /// letterboxing in Gfx::render. None outside the picture.
    fn to_framebuffer(&self, px: f64, py: f64) -> Option<(u16, u16)> {
        let g = self.gfx.as_ref()?;
        let (fw, fh) = {
            let fb = self.shared.fb.lock().unwrap();
            (fb.width as f64, fb.height as f64)
        };
        let (ww, wh) = (g.config.width as f64, g.config.height as f64);
        let s = (ww / fw).min(wh / fh);
        let (ox, oy) = ((ww - fw * s) / 2.0, (wh - fh * s) / 2.0);
        let (x, y) = ((px - ox) / s, (py - oy) / s);
        (x >= 0.0 && y >= 0.0 && x < fw && y < fh).then_some((x as u16, y as u16))
    }
}

impl ApplicationHandler<UserEvent> for App {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        if self.gfx.is_some() {
            return;
        }
        let (w, h) = {
            let fb = self.shared.fb.lock().unwrap();
            (fb.width, fb.height)
        };
        let window = Arc::new(
            el.create_window(
                Window::default_attributes()
                    .with_title("Raritan KX II")
                    .with_inner_size(winit::dpi::LogicalSize::new(w, h)),
            )
            .expect("create window"),
        );
        self.gfx = Some(pollster::block_on(Gfx::new(window)).expect("init wgpu"));
    }

    fn user_event(&mut self, el: &ActiveEventLoop, ev: UserEvent) {
        match ev {
            UserEvent::Redraw => {
                if let Some(g) = &self.gfx {
                    g.window.request_redraw();
                }
            }
            UserEvent::Status(msg) => {
                if let Some(g) = &self.gfx {
                    g.window.set_title(&format!("Raritan KX II — {msg}"));
                }
            }
            UserEvent::NetDone(msg) => {
                eprintln!("connection: {msg}");
                if let Some(g) = &self.gfx {
                    g.window.set_title(&format!("Raritan KX II — {msg}"));
                } else {
                    el.exit();
                }
            }
        }
    }

    fn window_event(&mut self, el: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => {
                self.release_all();
                el.exit();
            }
            WindowEvent::Resized(size) => {
                if let Some(g) = &mut self.gfx {
                    g.resize(size.width, size.height);
                }
            }
            WindowEvent::Focused(false) => self.release_all(),
            WindowEvent::ModifiersChanged(m) => self.mods = m.state(),
            WindowEvent::KeyboardInput { event, .. } => {
                if event.repeat {
                    return; // the target does its own autorepeat
                }
                let PhysicalKey::Code(code) = event.physical_key else { return };
                // Client shortcuts, Cmd+Ctrl+E / Cmd+Ctrl+I: eject / insert the
                // virtual media. The letter isn't sent to the target.
                if event.state == ElementState::Pressed
                    && self.mods.super_key()
                    && self.mods.control_key()
                {
                    let cmd = match code {
                        KeyCode::KeyE => Some(vmedia::Command::Eject),
                        KeyCode::KeyI => Some(vmedia::Command::Insert),
                        _ => None,
                    };
                    if let Some(cmd) = cmd {
                        if self.vm.send(cmd).is_err() {
                            eprintln!("no virtual media session (start with --iso or --image)");
                        }
                        return;
                    }
                }
                let Some(num) = keymap::key_number(code) else {
                    eprintln!("unmapped key {code:?}");
                    return;
                };
                let down = event.state == ElementState::Pressed;
                let changed = if down { self.held.insert(num) } else { self.held.remove(&num) };
                if changed {
                    let _ = self.keys.send(protocol::key_message(num, down).to_vec());
                }
            }
            WindowEvent::CursorMoved { position, .. } => {
                if let Some(p) = self.to_framebuffer(position.x, position.y) {
                    if self.pointer != Some(p) {
                        self.pointer = Some(p);
                        self.send_pointer(0);
                    }
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let bit = match button {
                    MouseButton::Left => protocol::BUTTON_LEFT,
                    MouseButton::Middle => protocol::BUTTON_MIDDLE,
                    MouseButton::Right => protocol::BUTTON_RIGHT,
                    _ => return,
                };
                let old = self.buttons;
                if state == ElementState::Pressed {
                    self.buttons |= bit;
                } else {
                    self.buttons &= !bit;
                }
                if self.buttons != old {
                    self.send_pointer(0);
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                // winit: positive y scrolls up; the KVM wants notches, positive = down.
                let notches = match delta {
                    MouseScrollDelta::LineDelta(_, y) => -(y.round() as i32),
                    MouseScrollDelta::PixelDelta(p) => {
                        const PX_PER_NOTCH: f64 = 40.0;
                        self.scroll_px += p.y;
                        let n = (self.scroll_px / PX_PER_NOTCH).trunc();
                        self.scroll_px -= n * PX_PER_NOTCH;
                        -(n as i32)
                    }
                };
                if notches != 0 {
                    self.send_pointer(notches.clamp(-127, 127) as i16);
                }
            }
            WindowEvent::RedrawRequested => {
                if let Some(g) = &mut self.gfx {
                    if let Err(e) = g.render(&self.shared) {
                        eprintln!("render: {e:#}");
                    }
                }
            }
            _ => {}
        }
    }
}

struct Gfx {
    window: Arc<Window>,
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    config: wgpu::SurfaceConfiguration,
    pipeline: wgpu::RenderPipeline,
    layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    scale_buf: wgpu::Buffer,
    tex: Option<(wgpu::Texture, wgpu::BindGroup, u32, u32)>,
}

impl Gfx {
    async fn new(window: Arc<Window>) -> Result<Self> {
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
        let surface = instance.create_surface(window.clone())?;
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                compatible_surface: Some(&surface),
                ..Default::default()
            })
            .await?;
        let (device, queue) = adapter.request_device(&wgpu::DeviceDescriptor::default()).await?;

        let size = window.inner_size();
        let caps = surface.get_capabilities(&adapter);
        // Non-sRGB surface so the KVM's pixel values are shown unchanged.
        let format = caps.formats.iter().copied().find(|f| !f.is_srgb()).unwrap_or(caps.formats[0]);
        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            width: size.width.max(1),
            height: size.height.max(1),
            present_mode: wgpu::PresentMode::AutoVsync,
            desired_maximum_frame_latency: 2,
            alpha_mode: caps.alpha_modes[0],
            view_formats: vec![],
        };
        surface.configure(&device, &config);

        let shader = device.create_shader_module(wgpu::include_wgsl!("shader.wgsl"));
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: None,
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::VERTEX,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });
        let pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: None,
            bind_group_layouts: &[&layout],
            push_constant_ranges: &[],
        });
        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: None,
            layout: Some(&pl),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                targets: &[Some(format.into())],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleStrip,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: Default::default(),
            multiview: None,
            cache: None,
        });
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            ..Default::default()
        });
        let scale_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        Ok(Self { window, surface, device, queue, config, pipeline, layout, sampler, scale_buf, tex: None })
    }

    fn resize(&mut self, w: u32, h: u32) {
        self.config.width = w.max(1);
        self.config.height = h.max(1);
        self.surface.configure(&self.device, &self.config);
        self.window.request_redraw();
    }

    fn upload(&mut self, shared: &Shared) {
        let fb = shared.fb.lock().unwrap();
        let (w, h) = (fb.width, fb.height);
        if !matches!(self.tex, Some((_, _, tw, th)) if tw == w && th == h) {
            let tex = self.device.create_texture(&wgpu::TextureDescriptor {
                label: Some("framebuffer"),
                size: wgpu::Extent3d { width: w, height: h, depth_or_array_layers: 1 },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Rgba8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
                view_formats: &[],
            });
            let view = tex.create_view(&Default::default());
            let bg = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: None,
                layout: &self.layout,
                entries: &[
                    wgpu::BindGroupEntry { binding: 0, resource: wgpu::BindingResource::TextureView(&view) },
                    wgpu::BindGroupEntry { binding: 1, resource: wgpu::BindingResource::Sampler(&self.sampler) },
                    wgpu::BindGroupEntry { binding: 2, resource: self.scale_buf.as_entire_binding() },
                ],
            });
            self.tex = Some((tex, bg, w, h));
            shared.dirty.store(true, Ordering::Release);
        }
        if shared.dirty.swap(false, Ordering::AcqRel) {
            let (tex, ..) = self.tex.as_ref().unwrap();
            self.queue.write_texture(
                tex.as_image_copy(),
                fb.rgb_bytes(),
                wgpu::TexelCopyBufferLayout { offset: 0, bytes_per_row: Some(4 * w), rows_per_image: Some(h) },
                wgpu::Extent3d { width: w, height: h, depth_or_array_layers: 1 },
            );
        }
    }

    fn render(&mut self, shared: &Shared) -> Result<()> {
        self.upload(shared);
        let (_, bg, fw, fh) = self.tex.as_ref().unwrap();

        // Letterbox: fit the framebuffer inside the window.
        let (ww, wh) = (self.config.width as f32, self.config.height as f32);
        let s = (ww / *fw as f32).min(wh / *fh as f32);
        let scale = [*fw as f32 * s / ww, *fh as f32 * s / wh, 0.0, 0.0];
        self.queue.write_buffer(&self.scale_buf, 0, bytemuck::cast_slice(&scale));

        let frame = match self.surface.get_current_texture() {
            Ok(f) => f,
            Err(wgpu::SurfaceError::Outdated | wgpu::SurfaceError::Lost) => {
                self.surface.configure(&self.device, &self.config);
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        let view = frame.texture.create_view(&Default::default());
        let mut enc = self.device.create_command_encoder(&Default::default());
        {
            let mut pass = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: None,
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });
            pass.set_pipeline(&self.pipeline);
            pass.set_bind_group(0, bg, &[]);
            pass.draw(0..4, 0..1);
        }
        self.queue.submit([enc.finish()]);
        self.window.pre_present_notify();
        frame.present();
        Ok(())
    }
}
