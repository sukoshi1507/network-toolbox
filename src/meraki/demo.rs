//! Canned answers for the demo mode and the tests. Nothing leaves the PC.

use super::Api;

pub struct DemoApi;

impl Api for DemoApi {
    fn get(&self, path: &str) -> Result<String, String> {
        let path = path.split('?').next().unwrap_or(path);
        let body = match path {
            "/organizations" => r#"[{"id":"1001","name":"Lab Org"},{"id":"1002","name":"Annex"}]"#,
            "/organizations/1001/networks" => {
                r#"[{"id":"N_1","name":"HQ switching","productTypes":["switch","wireless"]},{"id":"N_2","name":"Branch","productTypes":["appliance"]}]"#
            }
            "/organizations/1002/networks" => "[]",
            "/networks/N_1/devices" => {
                r#"[{"serial":"Q2AA-AAAA-0001","name":"Access switch 1","model":"MS120-24P","mac":"00:18:0a:00:00:01","lanIp":"192.0.2.11"},
                    {"serial":"Q2BB-BBBB-0002","name":"Access point 1","model":"MR46","mac":"00:18:0a:00:00:02","lanIp":"192.0.2.21"}]"#
            }
            "/networks/N_2/devices" => "[]",
            "/devices/Q2AA-AAAA-0001/switch/ports/statuses" => {
                r#"[{"portId":"1","enabled":true,"status":"Connected","isUplink":false,"speed":"1 Gbps","duplex":"full","clientCount":1,"poe":{"isAllocated":true},"lldp":{"systemName":"Desk phone 12","portId":"PC"},"errors":[],"warnings":[]},
                    {"portId":"2","enabled":true,"status":"Disconnected","isUplink":false,"speed":"","duplex":"","clientCount":0,"poe":{"isAllocated":false},"errors":[],"warnings":["Port is flapping"]},
                    {"portId":"10","enabled":false,"status":"Disabled","isUplink":false,"errors":[],"warnings":[]},
                    {"portId":"25","enabled":true,"status":"Connected","isUplink":true,"speed":"10 Gbps","duplex":"full","clientCount":0,"cdp":{"deviceId":"core-sw","portId":"Te1/0/1"},"errors":[],"warnings":[]}]"#
            }
            _ => return Err("not found on the dashboard".to_owned()),
        };
        Ok(body.to_owned())
    }
}
