use network_toolbox::meraki::{
    Api, Client, DemoApi, parse_devices, parse_networks, parse_organizations, parse_ports,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn parses_organizations_networks_and_devices_sorted() {
    let orgs = parse_organizations(
        r#"[{"id":"2","name":"beta"},{"id":"1","name":"Alpha"},{"name":"no id"}]"#,
    )
    .unwrap();
    assert_eq!(
        orgs.iter().map(|o| o.name.as_str()).collect::<Vec<_>>(),
        ["Alpha", "beta"]
    );
    let nets = parse_networks(r#"[{"id":"N_1","name":"HQ","productTypes":["switch","wireless"]}]"#)
        .unwrap();
    assert_eq!(nets[0].products, ["switch", "wireless"]);
    let devices = parse_devices(
        r#"[{"serial":"Q-1","name":"","model":"MR46","lanIp":null},{"serial":"Q-2","name":"A","model":"ms120-24p","lanIp":"10.0.0.2"}]"#,
    )
    .unwrap();
    assert_eq!(devices[0].serial, "Q-1", "a blank name sorts first");
    assert!(!devices[0].is_switch());
    assert!(devices[1].is_switch());
    assert_eq!(devices[1].lan_ip, "10.0.0.2");
    assert_eq!(devices[0].lan_ip, "");
}

#[test]
fn parses_ports_with_neighbours_poe_and_numeric_order() {
    let body = DemoApi
        .get("/devices/Q2AA-AAAA-0001/switch/ports/statuses")
        .unwrap();
    let ports = parse_ports(&body).unwrap();
    assert_eq!(
        ports.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["1", "2", "10", "25"]
    );
    assert_eq!(ports[0].neighbor, "Desk phone 12 · PC");
    assert_eq!(ports[0].poe_allocated, Some(true));
    assert_eq!(ports[1].warnings, ["Port is flapping"]);
    assert!(!ports[2].enabled);
    assert!(ports[3].uplink);
    assert_eq!(
        ports[3].neighbor, "core-sw · Te1/0/1",
        "CDP when there is no LLDP"
    );
}

#[test]
fn dashboard_errors_are_readable_and_bad_answers_are_rejected() {
    let err = parse_organizations(r#"{"errors":["Invalid API key"]}"#).unwrap_err();
    assert_eq!(err, "Invalid API key");
    assert!(parse_ports("<html>").is_err());
    assert!(parse_ports("{}").is_err());
    assert!(parse_devices("[]").unwrap().is_empty());
}

struct Recorder(Mutex<Vec<String>>);

impl Api for Recorder {
    fn get(&self, path: &str) -> Result<String, String> {
        self.0.lock().unwrap().push(path.to_owned());
        DemoApi.get(path)
    }
}

fn wait(client: &Client) {
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(10));
        if client.with_state(|s| s.busy).unwrap() == 0 {
            return;
        }
    }
    panic!("the request did not finish");
}

#[test]
fn client_walks_the_hierarchy_and_journals_requests_without_a_key() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("meraki-journal");
    let _ = std::fs::remove_dir_all(&dir);
    let recorder = Arc::new(Recorder(Mutex::default()));
    let waker: network_toolbox::capture::Waker = Arc::new(|| {});
    let client = Client::new(recorder.clone(), false, dir.clone(), waker);
    client.organizations();
    wait(&client);
    assert_eq!(client.with_state(|s| s.organizations.len()).unwrap(), 2);
    client.networks("1001");
    wait(&client);
    client.devices("N_1");
    wait(&client);
    assert_eq!(client.with_state(|s| s.devices.len()).unwrap(), 2);
    client.ports("Q2AA-AAAA-0001");
    wait(&client);
    assert_eq!(client.with_state(|s| s.ports.len()).unwrap(), 4);
    assert_eq!(
        client.with_state(|s| s.ports_of.clone()).unwrap(),
        "Q2AA-AAAA-0001"
    );

    // Choosing another organisation clears what hung below it.
    client.networks("1002");
    wait(&client);
    assert_eq!(
        client
            .with_state(|s| (s.networks.len(), s.devices.len(), s.ports.len()))
            .unwrap(),
        (0, 0, 0)
    );

    // A failure is shown, and the next request clears it.
    client.devices("missing");
    wait(&client);
    assert_eq!(
        client.with_state(|s| s.error.clone()).unwrap().as_deref(),
        Some("not found on the dashboard")
    );
    client.organizations();
    wait(&client);
    assert!(client.with_state(|s| s.error.is_none()).unwrap());

    let requests = recorder.0.lock().unwrap().clone();
    assert!(
        requests.iter().all(|p| p.starts_with('/')),
        "paths only, never a key: {requests:?}"
    );
    let log = std::fs::read_to_string(dir.join("active.log")).unwrap();
    assert!(log.contains("meraki-api") && log.contains("/organizations/1001/networks"));
    assert!(!log.to_lowercase().contains("bearer"));
}

#[test]
fn identifiers_cannot_change_the_request_path() {
    let recorder = Arc::new(Recorder(Mutex::default()));
    let waker: network_toolbox::capture::Waker = Arc::new(|| {});
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("meraki-enc");
    let client = Client::new(recorder.clone(), true, dir, waker);
    client.devices("../organizations?x=1");
    wait(&client);
    let requests = recorder.0.lock().unwrap().clone();
    assert_eq!(requests, ["/networks/..%2Forganizations%3Fx%3D1/devices"]);
}
