//! Linux queues ICMP errors on the socket that sent the quoted datagram.
//! Use a dedicated socket so reading them never races the QUIC receive loop.

use std::{
	mem::{offset_of, size_of, zeroed},
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
	os::fd::AsRawFd as _,
};

pub(super) struct Rejection {
	pub(super) kind:   u8,
	pub(super) code:   u8,
	pub(super) sender: IpAddr,
}

/// Send one datagram too short to be QUIC. A failure to probe must not
/// affect the handshake or change the diagnosis.
pub(super) fn probe(addr: SocketAddr) -> Option<UdpSocket> {
	let (local, level, option) = match addr {
		SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED.into(), libc::IPPROTO_IP, libc::IP_RECVERR),
		SocketAddr::V6(_) => {
			(IpAddr::V6(Ipv6Addr::UNSPECIFIED), libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
		},
	};
	let socket = UdpSocket::bind((local, 0)).ok()?;
	socket.set_nonblocking(true).ok()?;
	socket.connect(addr).ok()?;
	let enabled: libc::c_int = 1;
	// SAFETY: the socket is live and both RECVERR options take one initialized
	// int.
	let result = unsafe {
		libc::setsockopt(
			socket.as_raw_fd(),
			level,
			option,
			(&raw const enabled).cast(),
			size_of_val(&enabled) as libc::socklen_t,
		)
	};
	if result != 0 {
		return None;
	}
	socket.send(&[0]).ok()?;
	Some(socket)
}

// RECVERR is the only control message enabled. Linux appends SO_EE_OFFENDER
// immediately after sock_extended_err; the sender can be a gateway, not the
// peer.
#[repr(C)]
struct Control {
	header: libc::cmsghdr,
	error:  libc::sock_extended_err,
	sender: Sender,
}

#[repr(C)]
union Sender {
	v4: libc::sockaddr_in,
	v6: libc::sockaddr_in6,
}

/// Read the queued error, if any, without waiting or consuming normal data.
pub(super) fn rejection(socket: &UdpSocket) -> Option<Rejection> {
	// SAFETY: all fields are integers, byte arrays or nullable C pointers.
	// No payload buffer is needed: only the ancillary data matters.
	let (mut msg, mut control): (libc::msghdr, Control) = unsafe { zeroed() };
	msg.msg_control = (&raw mut control).cast();
	msg.msg_controllen = size_of::<Control>() as _;
	// SAFETY: msg points to a live, aligned control buffer of the stated size.
	let received = unsafe {
		libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT)
	};
	if received < 0 || msg.msg_flags & libc::MSG_CTRUNC != 0 {
		return None;
	}
	control.rejection(msg.msg_controllen as _)
}

impl Control {
	fn rejection(&self, received: usize) -> Option<Rejection> {
		let len: usize = self.header.cmsg_len as _;
		if len > received {
			return None;
		}
		let kind = self.error.ee_type;
		let code = self.error.ee_code;
		let sender =
			match (self.header.cmsg_level, self.header.cmsg_type, self.error.ee_origin, kind, code) {
				(libc::IPPROTO_IP, libc::IP_RECVERR, libc::SO_EE_ORIGIN_ICMP, 3, 9 | 10 | 13)
					if len >= offset_of!(Self, sender) + size_of::<libc::sockaddr_in>() =>
				{
					// SAFETY: the IPv4 record includes a complete sockaddr_in of
					// integer fields.
					let addr = unsafe { self.sender.v4 };
					if i32::from(addr.sin_family) != libc::AF_INET {
						return None;
					}
					IpAddr::from(addr.sin_addr.s_addr.to_ne_bytes())
				},
				(libc::IPPROTO_IPV6, libc::IPV6_RECVERR, libc::SO_EE_ORIGIN_ICMP6, 1, 1 | 5 | 6)
					if len >= offset_of!(Self, sender) + size_of::<libc::sockaddr_in6>() =>
				{
					// SAFETY: the IPv6 record includes a complete sockaddr_in6 of
					// integer fields.
					let addr = unsafe { self.sender.v6 };
					if i32::from(addr.sin6_family) != libc::AF_INET6 {
						return None;
					}
					IpAddr::from(addr.sin6_addr.s6_addr)
				},
				_ => return None,
			};
		Some(Rejection { kind, code, sender })
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn only_explicit_icmp_policy_errors_identify_a_rejecting_gateway() {
		// SAFETY: Control contains only integer fields and byte arrays.
		let mut record: Control = unsafe { zeroed() };
		let len = size_of::<Control>();
		record.header.cmsg_len = len as _;
		record.header.cmsg_level = libc::IPPROTO_IP;
		record.header.cmsg_type = libc::IP_RECVERR;
		record.error.ee_errno = libc::EHOSTUNREACH as u32;
		record.error.ee_type = 3;
		record.error.ee_code = 13;
		record.sender.v4.sin_family = libc::AF_INET as _;
		record.sender.v4.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 1]);
		assert!(record.rejection(len).is_none(), "errno without ICMP origin");
		record.error.ee_origin = libc::SO_EE_ORIGIN_ICMP;
		assert!(record.rejection(len - 1).is_none(), "truncated message");
		let reject = record
			.rejection(len)
			.expect("ICMP administratively prohibited");
		assert_eq!(reject.sender, IpAddr::from([192, 0, 2, 1]));
		assert_eq!((reject.kind, reject.code), (3, 13));
		record.error.ee_code = 3;
		assert!(record.rejection(len).is_none(), "port unreachable");
	}
}
