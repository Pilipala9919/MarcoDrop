// SPDX-License-Identifier: GPL-3.0-only
//! Isolated integration fixture. Two fixed sockets, two in-memory IP media, no OS networking.
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv6Address},
};
use std::{
    collections::VecDeque,
    io::{self, BufRead, Write},
};

#[derive(Default)]
struct Wire {
    ingress: VecDeque<Vec<u8>>,
    egress: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}
impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        self.ingress
            .pop_front()
            .map(|p| (Rx(p), Tx(&mut self.egress)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.egress))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps
    }
}
fn address(id: u8) -> IpAddress {
    IpAddress::Ipv6(Ipv6Address::new(
        0xfe80, 0, 0, 0, 0, 0xff, 0xfe00, id as u16,
    ))
}
struct Host {
    iface: Interface,
    wire: Wire,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
}
impl Host {
    fn new(id: u8) -> Self {
        let mut wire = Wire::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = u64::from(id);
        let mut iface = Interface::new(config, &mut wire, Instant::from_micros(0));
        iface.update_ip_addrs(|list| list.push(IpCidr::new(address(id), 64)).unwrap());
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 8192]),
            tcp::SocketBuffer::new(vec![0; 8192]),
        );
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        if id == 2 {
            socket.listen((address(2), 8773)).unwrap();
        }
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        Self {
            iface,
            wire,
            sockets,
            handle,
        }
    }
    fn command(&mut self, command: &str, data: &str) -> Result<String, ()> {
        let sock = self.sockets.get_mut::<tcp::Socket>(self.handle);
        match command {
            "poll" => {
                self.iface.poll(
                    Instant::from_micros(data.parse::<i64>().map_err(|_| ())?),
                    &mut self.wire,
                    &mut self.sockets,
                );
            }
            "state" => return Ok(format!("{:?}", sock.state())),
            "listen-port" if sock.is_listening() => {
                return Ok(sock.listen_endpoint().port.to_string())
            }
            "connect" => {
                let (ip, port) = data.split_once(',').ok_or(())?;
                let ip = IpAddress::Ipv6(ip.parse::<Ipv6Address>().map_err(|_| ())?);
                let port = port.parse::<u16>().map_err(|_| ())?;
                if ip != address(2) || port == 0 || !self.iface.has_ip_addr(address(1)) {
                    return Err(());
                }
                sock.connect(self.iface.context(), (ip, port), (address(1), 50001))
                    .map_err(|_| ())?;
            }
            "send" => {
                let bytes = decode(data)?;
                if sock.send_slice(&bytes).map_err(|_| ())? != bytes.len() {
                    return Err(());
                }
            }
            "recv" => {
                if !sock.can_recv() {
                    return Ok("-".into());
                }
                let mut buf = [0; 2048];
                let n = sock.recv_slice(&mut buf).map_err(|_| ())?;
                return Ok(encode(&buf[..n]));
            }
            "packet" => {
                return Ok(self
                    .wire
                    .egress
                    .pop_front()
                    .map_or_else(|| "-".into(), |p| encode(&p)))
            }
            "input" => {
                let p = decode(data)?;
                if p.len() < 60 || p.len() > 1280 || p[6] != 6 || self.wire.ingress.len() > 32 {
                    return Err(());
                }
                self.wire.ingress.push_back(p);
            }
            "close" => sock.close(),
            _ => return Err(()),
        }
        Ok("ok".into())
    }
}
fn decode(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() > 4096 || s.is_empty() || s.len() & 1 != 0 || !s.is_ascii() {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
        .collect()
}
fn encode(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn main() {
    let mut hosts = [Host::new(1), Host::new(2)];
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let mut fields = line.split_whitespace();
        let cmd = fields.next().unwrap_or("");
        let which = match fields.next() {
            Some("1") => 0,
            Some("2") => 1,
            _ => break,
        };
        let result = if cmd == "reset" {
            hosts = [Host::new(1), Host::new(2)];
            Ok("ok".into())
        } else {
            hosts[which].command(cmd, fields.next().unwrap_or(""))
        };
        println!("{}", result.unwrap_or_else(|()| "invalid".into()));
        if io::stdout().flush().is_err() {
            break;
        }
    }
}
