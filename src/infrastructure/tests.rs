use super::*;
use crate::{Declared, Firewall, crossings};

/// The nodes this file's cluster is written with, each found in the test
/// cluster by what it declares: one that receives, Windows and online, and
/// one that sends, neither.
fn names() -> (String, String) {
    let cluster = configure::fixture::test_cluster();
    let named = |role: &str| cluster.with_role(role).name.clone();
    (named("receiving"), named("sending"))
}

fn cluster((windows, linux): &(String, String)) -> String {
    let name = &configure::fixture::test_cluster().name;
    format!(
        r#"
[service]
name = "xmip"
cluster_name = "{name}"

[nodes.{windows}]
roles = "receiving"
capabilities = ["online"]

[nodes.{linux}]
roles = "sending"

[environment]
domain_controller = "controller"
gateway = "way-out"

[environment.machine]
os = "Plain"

[environment.machines.{windows}]
os = "Member"

[environment.images.Plain]
family = "Linux"

[environment.images.Member]
family = "Windows"
"#
    )
}

/// Each of `node`'s needs: what, whom, where, and what `firewall` declares.
fn found(cluster: &str, node: &str, firewall: &Firewall) -> Vec<String> {
    crossings(cluster, node, Some(firewall))
        .expect("crossed")
        .iter()
        .filter_map(|one| {
            let (declared, why) = firewall.tried(one);
            assert_eq!(declared == Declared::Closed, why.starts_with("REFUSED"));
            Some(format!(
                "{} {} {} {} {}",
                one.need?.words(),
                one.peer,
                one.protocol,
                one.place,
                declared.words()
            ))
        })
        .collect()
}

#[test]
fn a_machine_needs_its_name_server_its_domain_and_its_way_out() {
    let names = names();
    let (windows, linux) = &names;
    let cluster = cluster(&names);
    let firewall = Firewall::read(&format!(
        "[[infrastructure]]\nto = \"controller\"\nports = [\"53/udp\", \"88-135/tcp\", \
         \"49152-65535/tcp\"]\n\
         [[infrastructure]]\nfrom = [\"{linux}\"]\nthrough = \"way-out\"\n"
    ))
    .expect("read");
    firewall.agrees(&cluster).expect("they agree");

    assert_eq!(
        found(&cluster, linux, &firewall),
        [
            "name server controller udp 53 open",
            "name server controller tcp 53 closed",
        ]
    );
    assert_eq!(
        found(&cluster, windows, &firewall),
        [
            "name server controller udp 53 open",
            "name server controller tcp 53 closed",
            "domain controller controller tcp 88 open",
            "domain controller controller udp 88 closed",
            "domain controller controller udp 123 closed",
            "domain controller controller tcp 135 open",
            "domain controller controller tcp 389 closed",
            "domain controller controller udp 389 closed",
            "domain controller controller tcp 445 closed",
            "domain controller controller tcp 464 closed",
            "domain controller controller udp 464 closed",
            "domain controller controller tcp 3268 closed",
            "domain controller controller tcp 49152-65535 open",
            "gateway way-out ip any port closed",
        ]
    );
}

#[test]
fn a_file_that_names_no_machine_gives_a_node_no_need() {
    let names = names();
    let silent = format!("[nodes.{}]\nroles = \"receiving\"\n", names.0);
    assert_eq!(needed(&silent, &names.0), Ok(Vec::new()));
}

#[test]
fn infrastructure_that_does_not_read_or_agree_is_refused() {
    for (written, why) in [
        ("to = \"controller\"", "one"),
        ("to = \"controller\"\nports = [\"53\"]", "says '53'"),
        ("to = \"controller\"\nports = [\"0/udp\"]", "says '0/udp'"),
        (
            "to = \"controller\"\nports = [\"9-5/tcp\"]",
            "says '9-5/tcp'",
        ),
        ("through = \"way-out\"\nports = [\"53/udp\"]", "one"),
        ("through = \" \"", "an empty word"),
    ] {
        let refused =
            Firewall::read(&format!("[[infrastructure]]\n{written}\n")).expect_err("does not read");
        let start = "REFUSED: the firewall's infrastructure 1 ";
        assert!(
            refused.starts_with(start) && refused.contains(why),
            "{refused}"
        );
    }
    let strange = "[[infrastructure]]\nfrom = [\"stranger\"]\nthrough = \"elsewhere\"\n";
    let said = Firewall::read(strange)
        .expect("read")
        .agrees(&cluster(&names()))
        .expect_err("they disagree");
    assert!(
        said.contains("no domain controller and no gateway")
            && said.contains("to stranger, no node of the cluster"),
        "{said}"
    );
}
