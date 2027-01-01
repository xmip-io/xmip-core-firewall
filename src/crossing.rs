//! Every crossing one node makes, taken from the cluster's file and its
//! firewall, and each tried as the firewall would meet it: what the
//! Permission, Firewall & Proxy Report presents (ADR-0072, amendments 2026-12-08 and
//! 2026-12-10).
//!
//! A node opens its operate listener to the nodes that operate and monitor
//! it, a Storage node its listener to every other node, the witness its to
//! the Storage nodes, the node serving the cluster's authority its to every
//! other node, and each Receive
//! Location placed on it to the far ends that send; it reaches every node's
//! operate listener where it operates, every Storage node, and the far ends
//! its Send Ports deliver to. A crossing inside the cluster meets no
//! firewall: it stands between the cluster and its far ends. A Location's
//! crossing is tried from every far end on its side, so the one its opening
//! names is let through and every other is refused. Last come those its
//! machine itself needs: its name server, its domain controller and its
//! gateway ([`Need`]).

use configure::cluster;
use configure::listening::{self, Listener};
use configure::placed::{self, Placed};
use node::NodeRole;

use crate::infrastructure::{self, Need};
use crate::{Direction, Firewall, Opening, Place};

/// The peer of a Location's crossing where no firewall names a far end.
pub const ANY_FAR_END: &str = "any far end";

/// The protocol of a Location's crossing no opening declares.
pub const NOT_DECLARED: &str = "not declared";

/// One crossing a node makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crossing {
    pub node: String,
    pub direction: Direction,
    pub protocol: String,
    pub place: Place,
    /// Explicit Send Location port, independent of the firewall path.
    pub destination_port: Option<u16>,
    pub peer: String,
    /// Whether the peer is a node of the cluster, inside the firewall.
    pub inside: bool,
    /// What the node's machine needs by it; none where Xmip itself makes it.
    pub need: Option<Need>,
}

impl Crossing {
    /// Who reaches whom: the peer and the node, as `direction` orders them.
    fn ends(&self) -> (&str, &str) {
        match self.direction {
            Direction::Inbound => (&self.peer, &self.node),
            Direction::Outbound => (&self.node, &self.peer),
        }
    }
}

/// What the firewall declares of a crossing: open or closed, or nothing
/// where no firewall is declared or no far end is named on its side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::enum_variant_names,
    reason = "not declared is the Report's own word for a crossing no firewall names"
)]
pub enum Declared {
    /// Let through: an opening names it, or it stays inside the cluster.
    Open,
    /// Shut: no opening names it.
    Closed,
    /// No firewall is declared, or no far end is named on its side.
    NotDeclared,
}

impl Declared {
    /// Its words, as every answer says it.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::NotDeclared => "not declared",
        }
    }
}

impl Firewall {
    /// What the firewall declares of `crossing`, and why in a sentence.
    #[must_use]
    pub fn tried(&self, crossing: &Crossing) -> (Declared, String) {
        if let Some(need) = crossing.need {
            return match infrastructure::tried(&self.infrastructure, crossing, need) {
                Ok(why) => (Declared::Open, why),
                Err(refused) => (Declared::Closed, refused),
            };
        }
        let (from, to) = crossing.ends();
        let at = format!("{} {}", crossing.protocol, crossing.place);
        if crossing.inside {
            let said =
                format!("{from} reaches {to} over {at} inside the cluster, no firewall between");
            return (Declared::Open, said);
        }
        if crossing.peer == ANY_FAR_END {
            let said = "no far end is named on this side, so no opening is declared".to_string();
            return (Declared::NotDeclared, said);
        }
        match self.let_through(from, to, &crossing.place) {
            Ok(opening) => (
                Declared::Open,
                format!(
                    "{from} reaches {to} over {at}: {} lets it through",
                    opening.capability
                ),
            ),
            Err(refused) => (Declared::Closed, refused),
        }
    }
}

/// Every crossing the node `node` of the cluster's file `cluster` makes,
/// inbound first: its operate listener, its Storage listener where it keeps
/// Xmip Storage, and each Receive Location placed on it; then each operate
/// listener it reaches, each Storage node, each Send Port placed on it, and
/// what its machine needs of the network.
/// A Location's crossing is one for each far end `firewall` names on its
/// side, or one with [`ANY_FAR_END`] where none is named.
///
/// # Errors
/// Where the file does not read, does not declare `node`, or its work is
/// not placed.
pub fn crossings(
    cluster: &str,
    node: &str,
    firewall: Option<&Firewall>,
) -> Result<Vec<Crossing>, String> {
    let own = configure::parse_toml(&configure::slice(cluster, node)?)?;
    let roles = cluster::roles(cluster)?;
    let operators: Vec<&str> = roles
        .iter()
        .filter(|(_, roles)| {
            roles
                .iter()
                .any(|role| matches!(role, NodeRole::Operational | NodeRole::Monitoring))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    let keeps = roles
        .iter()
        .any(|(name, roles)| name == node && roles.contains(&NodeRole::Storage));
    let arbitrates = roles
        .iter()
        .any(|(name, roles)| name == node && roles.contains(&NodeRole::Witness));
    let others: Vec<&str> = roles
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| *name != node)
        .collect();
    let listeners = listening::listeners(&own);
    let listens = |one: Listener| {
        listeners
            .iter()
            .find(|(_, at)| *at == one)
            .map(|(port, _)| *port)
    };
    let operate = listens(Listener::Operate);
    let stored = listens(Listener::Storage);
    let storage: Vec<(String, u16)> = own
        .storage
        .nodes
        .iter()
        .chain(
            own.storage
                .witness
                .iter()
                .filter(|_| keeps)
                .map(|w| &w.address),
        )
        .filter_map(|address| {
            let (host, port) = net::authority::parse(address.as_str()).ok()?;
            Some((host.to_string(), port?))
        })
        .filter(|(host, _)| host != node)
        .collect();
    let declared = cluster::capabilities(cluster)?;
    let placements = placed::placements(cluster, &declared)?;
    let on: Vec<&placed::Placement> = placements.iter().filter(|one| one.node == node).collect();
    let inside = |peer: &str| roles.iter().any(|(name, _)| name == peer);
    let tcp = |direction, port: u16, peer: &str| Crossing {
        node: node.to_string(),
        direction,
        protocol: "tcp".to_string(),
        place: Place::Port(port),
        destination_port: None,
        peer: peer.to_string(),
        inside: inside(peer),
        need: None,
    };
    let mut found = Vec::new();
    for (direction, operating) in [(Direction::Inbound, true), (Direction::Outbound, false)] {
        if let Some(port) = operate {
            let peers: Vec<&str> = if operating {
                operators
                    .iter()
                    .copied()
                    .filter(|peer| *peer != node)
                    .collect()
            } else if operators.contains(&node) {
                others.clone()
            } else {
                Vec::new()
            };
            found.extend(peers.into_iter().map(|peer| tcp(direction, port, peer)));
        }
        match (direction, stored) {
            (Direction::Inbound, Some(port)) if keeps => {
                found.extend(
                    roles
                        .iter()
                        .filter(|(name, declared)| {
                            name != node && !declared.contains(&NodeRole::Witness)
                        })
                        .map(|(name, _)| tcp(direction, port, name)),
                );
            }
            (Direction::Inbound, Some(port)) if arbitrates => {
                found.extend(
                    roles
                        .iter()
                        .filter(|(_, declared)| declared.contains(&NodeRole::Storage))
                        .map(|(name, _)| tcp(direction, port, name)),
                );
            }
            (Direction::Outbound, _) => {
                found.extend(
                    storage
                        .iter()
                        .map(|(peer, port)| tcp(direction, *port, peer)),
                );
            }
            _ => {}
        }
        // Every other node fetches its certificate and the list of those
        // revoked from the node that serves the cluster's authority.
        if operating {
            for at in [Listener::Acme, Listener::Published] {
                if let Some(port) = listens(at) {
                    found.extend(others.iter().map(|peer| tcp(direction, port, peer)));
                }
            }
        }
        let placed = if operating {
            Placed::Receive
        } else {
            Placed::Send
        };
        for placement in on.iter().filter(|one| one.placed == placed) {
            let destination_port = if placed == Placed::Send {
                own.applications
                    .iter()
                    .filter(|app| app.name == placement.application)
                    .flat_map(|app| &app.send_ports)
                    .find(|bound| bound.node == node && bound.location.name == placement.name)
                    .and_then(|bound| net::Target::parse(&bound.location.address).ok())
                    .and_then(|target| target.host_and_port().ok()?.1)
            } else {
                None
            };
            found.extend(located(
                node,
                direction,
                placement,
                firewall,
                destination_port,
            ));
        }
    }
    found.extend(infrastructure::needed(cluster, node)?);
    Ok(found)
}

/// Every crossing each node of the cluster's file `cluster` makes, node by
/// node in the order the file declares them ([`crossings`]).
///
/// # Errors
/// Where the file does not read or its work is not placed.
pub fn every_crossing(cluster: &str, firewall: Option<&Firewall>) -> Result<Vec<Crossing>, String> {
    let mut every = Vec::new();
    for node in cluster::nodes(cluster)? {
        every.extend(crossings(cluster, &node, firewall)?);
    }
    Ok(every)
}

/// The crossings of one Location placed on `node`: one for each far end
/// `firewall` names on its side, over the protocol its opening at `node`
/// declares.
fn located(
    node: &str,
    direction: Direction,
    placement: &placed::Placement,
    firewall: Option<&Firewall>,
    destination_port: Option<u16>,
) -> Vec<Crossing> {
    let place = Place::Path(placement.folded());
    let opening: Option<&Opening> = firewall.and_then(|firewall| {
        firewall
            .openings()
            .iter()
            .find(|one| one.direction == direction && one.node() == node && one.place == place)
    });
    let protocol = opening.map_or(NOT_DECLARED, |one| one.protocol.as_str());
    let mut peers = firewall.map_or_else(Vec::new, |firewall| firewall.far_ends(direction));
    if peers.is_empty() {
        peers.push(ANY_FAR_END);
    }
    peers
        .into_iter()
        .map(|peer| Crossing {
            node: node.to_string(),
            direction,
            protocol: protocol.to_string(),
            place: place.clone(),
            destination_port,
            peer: peer.to_string(),
            inside: false,
            need: None,
        })
        .collect()
}
