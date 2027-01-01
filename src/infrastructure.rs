//! What a node's machine itself needs of the network, beside what Xmip
//! crosses: its name server, for a Windows machine its domain controller,
//! and the way out through the gateway (the owner, 2026-12-30: *If you are
//! dealing with firewall ports, bring the knowledge back to the Xmip proxy
//! and firewall report*). The cluster's file names them in `[environment]`,
//! and the firewall's file says in `[[infrastructure]]` which of them are
//! open, to which nodes.

use configure::cluster;
use node::ONLINE;
use serde::Deserialize;

use crate::{Crossing, Direction, Place};

/// The family of an operating system whose machines are members of the
/// environment's domain, as `[environment.images]` says it.
const WINDOWS: &str = "Windows";

/// The protocol of the way out through the gateway: whatever IP carries.
const IP: &str = "ip";

/// Where a name server answers.
const NAME_SERVER: &[&str] = &["53/udp", "53/tcp"];

/// Where a domain controller answers its members, its names apart:
/// Kerberos, the time, the RPC endpoint mapper, LDAP, SMB, the Kerberos
/// password, the global catalog and RPC's own range. Microsoft, *How to
/// configure a firewall for Active Directory domains and trusts*, its table
/// for Windows Server 2008 and later; LDAP over TLS is left to whoever uses
/// it, as Microsoft says there.
const DOMAIN_CONTROLLER: &[&str] = &[
    "88/tcp",
    "88/udp",
    "123/udp",
    "135/tcp",
    "389/tcp",
    "389/udp",
    "445/tcp",
    "464/tcp",
    "464/udp",
    "3268/tcp",
    "49152-65535/tcp",
];

/// What of the network a machine needs by a crossing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Where the far ends' names come from.
    NameServer,
    /// What a Windows machine is a member of its domain by.
    DomainController,
    /// The way out of a node that is online.
    Gateway,
}

impl Need {
    /// Its words, as every answer says it.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::NameServer => "name server",
            Self::DomainController => "domain controller",
            Self::Gateway => "gateway",
        }
    }
}

/// One `[[infrastructure]]` as the file writes it: the machine reached and
/// its ports, or the machine reached through; the nodes it is open to,
/// every node where none is named.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Written {
    #[serde(default)]
    from: Vec<String>,
    to: Option<String>,
    #[serde(default)]
    ports: Vec<String>,
    through: Option<String>,
}

/// One machine of the network the firewall opens to nodes: at the ports
/// named, or as the way through it where none is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Infrastructure {
    /// The nodes it is open to; every node where empty.
    from: Vec<String>,
    machine: String,
    /// Each port or range with its protocol; empty for the way through.
    ports: Vec<(Place, String)>,
}

impl Infrastructure {
    /// What the file wrote as its `which`th.
    ///
    /// # Errors
    /// Where it names neither a machine and its ports nor one to go
    /// through, or a port does not read.
    pub(crate) fn of(written: Written, which: usize) -> Result<Self, String> {
        let refused = |why: &str| format!("REFUSED: the firewall's infrastructure {which} {why}");
        let (machine, ports) = match (written.to, written.through) {
            (Some(to), None) if !written.ports.is_empty() => (to, written.ports),
            (None, Some(through)) if written.ports.is_empty() => (through, Vec::new()),
            _ => return Err(refused("names to and its ports, or through, one")),
        };
        if machine.trim().is_empty() || written.from.iter().any(|node| node.trim().is_empty()) {
            return Err(refused("names an empty word"));
        }
        let ports = ports
            .iter()
            .map(|said| {
                at(said).ok_or_else(|| {
                    refused(&format!(
                        "says '{said}', no port with its protocol, as 53/udp or 49152-65535/tcp"
                    ))
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            from: written.from,
            machine,
            ports,
        })
    }

    /// Whether it lets `crossing`, a machine's own need, through.
    fn opens(&self, crossing: &Crossing) -> bool {
        self.machine == crossing.peer
            && (self.from.is_empty() || self.from.contains(&crossing.node))
            && match crossing.need {
                Some(Need::Gateway) => self.ports.is_empty(),
                _ => self.ports.iter().any(|(place, protocol)| {
                    *protocol == crossing.protocol && place.holds(&crossing.place)
                }),
            }
    }

    /// Each way it does not agree with the cluster's file, whose nodes are
    /// `nodes` and whose `[environment]` names the machines `named`.
    pub(crate) fn disagreements(&self, nodes: &[String], named: &[String]) -> Vec<String> {
        let mut said = Vec::new();
        if !named.contains(&self.machine) {
            said.push(format!(
                "the firewall opens {} to nodes, which [environment] names as no domain \
                 controller and no gateway",
                self.machine
            ));
        }
        for node in self.from.iter().filter(|node| !nodes.contains(node)) {
            said.push(format!(
                "the firewall opens {} to {node}, no node of the cluster",
                self.machine
            ));
        }
        said
    }
}

/// Whether one of `opened` lets `crossing` through, which its node's machine
/// needs as `need`, and why in a sentence.
pub(crate) fn tried(
    opened: &[Infrastructure],
    crossing: &Crossing,
    need: Need,
) -> Result<String, String> {
    let (node, peer) = (&crossing.node, &crossing.peer);
    let at = match need {
        Need::Gateway => String::new(),
        _ => format!(" over {} {}", crossing.protocol, crossing.place),
    };
    let need = need.words();
    if opened.iter().any(|one| one.opens(crossing)) {
        Ok(format!(
            "{node} reaches its {need} {peer}{at}: the firewall's infrastructure lets it through"
        ))
    } else {
        Err(format!(
            "REFUSED by the firewall: no infrastructure it opens lets {node} reach its {need} \
             {peer}{at}"
        ))
    }
}

/// The machines the cluster's file `cluster` names in `[environment]` for
/// every machine's need, the domain controller first.
///
/// # Errors
/// Where the file does not read, or names one as anything but a word.
pub(crate) fn named(cluster: &str) -> Result<Vec<String>, String> {
    let found = [
        cluster::environment_word(cluster, cluster::DOMAIN_CONTROLLER)?,
        cluster::environment_word(cluster, cluster::GATEWAY)?,
    ];
    Ok(found.into_iter().flatten().collect())
}

/// The crossings `node` of the cluster's file `cluster` makes as a machine:
/// to its name server, which the domain controller is (ADR-0015, amendment
/// 2026-11-25); where it runs Windows, to the domain controller; and where
/// it declares `online`, out through the gateway.
///
/// # Errors
/// As [`named`], and where the node's capabilities do not read.
pub(crate) fn needed(cluster: &str, node: &str) -> Result<Vec<Crossing>, String> {
    let crossing = |need, peer: &str, place, protocol| Crossing {
        node: node.to_string(),
        direction: Direction::Outbound,
        protocol,
        place,
        destination_port: None,
        peer: peer.to_string(),
        inside: false,
        need: Some(need),
    };
    let mut found = Vec::new();
    if let Some(controller) = cluster::environment_word(cluster, cluster::DOMAIN_CONTROLLER)? {
        let mut reached = |need, ports: &[&str]| {
            found.extend(
                ports
                    .iter()
                    .filter_map(|said| at(said))
                    .map(|(place, protocol)| crossing(need, &controller, place, protocol)),
            );
        };
        reached(Need::NameServer, NAME_SERVER);
        if cluster::machine_family(cluster, node)?.as_deref() == Some(WINDOWS) {
            reached(Need::DomainController, DOMAIN_CONTROLLER);
        }
    }
    if let Some(gateway) = cluster::environment_word(cluster, cluster::GATEWAY)? {
        let online = cluster::capabilities(cluster)?
            .iter()
            .any(|(name, declared)| {
                name == node && declared.declared().iter().any(|w| w == ONLINE)
            });
        if online {
            found.push(crossing(
                Need::Gateway,
                &gateway,
                Place::ANY,
                IP.to_string(),
            ));
        }
    }
    Ok(found)
}

/// The port or range `said` names with its protocol, as `53/udp` or
/// `49152-65535/tcp`.
fn at(said: &str) -> Option<(Place, String)> {
    let (ports, protocol) = said.split_once('/')?;
    if !matches!(protocol, "tcp" | "udp") {
        return None;
    }
    let port = |said: &str| said.parse::<u16>().ok().filter(|port| *port > 0);
    let place = match ports.split_once('-') {
        None => Place::Port(port(ports)?),
        Some((first, last)) => {
            let (first, last) = (port(first)?, port(last)?);
            (first < last).then_some(Place::Ports(first, last))?
        }
    };
    Some((place, protocol.to_string()))
}

#[cfg(test)]
mod tests;
