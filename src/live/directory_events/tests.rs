use super::*;
use crate::evtx::accounts::build::{a, acc_records};
use crate::evtx::sample;
use crate::live::page;

const SUBJECT: &str = "SubjectUserSid=S-1-5-21-1-2-3-500;SubjectUserName=admin-lab;SubjectDomainName=LAB;SubjectLogonId=0x30dc2";

fn event(id: u16, failed: bool, data: &str) -> Element {
    let keywords = if failed {
        "0x8010000000000000"
    } else {
        "0x8020000000000000"
    };
    let provider = if id == LOG_CLEARED {
        LOG_PROVIDER
    } else {
        PROVIDER
    };
    let data: String = data
        .split(';')
        .filter_map(|d| d.split_once('='))
        .map(|(n, v)| format!("<Data Name='{n}'>{v}</Data>"))
        .collect();
    xml::parse(&format!(
        "<Event><System><Provider Name='{provider}'/><EventID>{id}</EventID><Keywords>{keywords}</Keywords><TimeCreated SystemTime='2026-12-26T10:00:00.0000000Z'/><EventRecordID>{id}</EventRecordID><Channel>Security</Channel><Computer>labdc.lab.test</Computer></System><EventData>{data}</EventData></Event>"
    ))
    .unwrap()
}

fn row(id: u16, failed: bool, data: &str) -> (&'static str, Value) {
    let set = redact::load(None).unwrap();
    let (table, e) = Entry::read(&event(id, failed, data)).unwrap();
    (table, e.row(table, &set))
}

#[test]
fn sign_ins_name_the_account_service_encryption_and_address() {
    let (table, v) = row(
        4768,
        false,
        "TargetUserName=lab-user01;TargetDomainName=LAB.TEST;TargetSid=S-1-5-21-1-2-3-1105;ServiceName=krbtgt;Status=0x0;TicketEncryptionType=0x12;PreAuthType=2;IpAddress=::ffff:192.0.2.7;IpPort=50111;CertIssuerName=",
    );
    assert_eq!(table, SIGN_INS);
    assert_eq!(v["result"], "Success");
    assert_eq!(v["account"], "lab-user01");
    assert_eq!(v["service"], "krbtgt");
    assert_eq!(v["encryption"], "AES-256");
    assert_eq!(v["address"], "192.0.2.7");
    assert_eq!(v["port"], 50111);
    assert_eq!(v["computer"], "labdc.lab.test");
    assert!(v["reason"].is_null() && v["issuer"].is_null());

    let (_, v) = row(
        4771,
        true,
        "TargetUserName=lab-user01;ServiceName=krbtgt/LAB;Status=0x18;PreAuthType=2;IpAddress=::1;IpPort=0",
    );
    assert_eq!(v["result"], "Failure");
    assert_eq!(v["reason"], "Wrong password");
    assert_eq!(v["address"], "::1");
    assert!(v["port"].is_null());

    let (_, v) = row(
        4769,
        true,
        "TargetUserName=x@LAB.TEST;ServiceName=http/none;Status=0x7;TicketEncryptionType=0xffffffff",
    );
    assert_eq!(v["reason"], "The service does not exist");
    assert!(v["encryption"].is_null());

    let (_, v) = row(
        4776,
        true,
        "PackageName=MICROSOFT_AUTHENTICATION_PACKAGE_V1_0;TargetUserName=lab-user01;Workstation=LABWS;Status=0xc000006a",
    );
    assert_eq!(v["reason"], "Wrong password");
    assert_eq!(v["workstation"], "LABWS");
    let (_, v) = row(4771, true, "TargetUserName=x;Status=0x7777");
    assert_eq!(v["reason"], "Another reason, see Status");
}

#[test]
fn account_changes_show_names_flags_and_no_user_parameters() {
    let (table, v) = row(
        4738,
        false,
        &format!(
            "TargetUserName=lab-user02;TargetDomainName=LAB;TargetSid=S-1-5-21-1-2-3-1106;{SUBJECT};SamAccountName=-;DisplayName=%%1793;AccountExpires=%%1794;UserParameters=LabPlanted;OldUacValue=0x15;NewUacValue=0x10210"
        ),
    );
    assert_eq!(table, ACCOUNTS);
    assert_eq!(v["account"], r"LAB\lab-user02");
    assert_eq!(v["by"], r"LAB\admin-lab");
    assert_eq!(v["logon"], "0x30dc2");
    assert_eq!(
        v["details"],
        json!([
            "AccountExpires: Never",
            "UserParameters: Present, not shown"
        ])
    );
    assert_eq!(
        v["flags_set"],
        json!(["Password never expires", "Pre-authentication not required"])
    );
    assert_eq!(
        v["flags_cleared"],
        json!(["Disabled", "Password not required"])
    );
    assert!(!v.to_string().contains("LabPlanted"));

    let (_, v) = row(
        4740,
        false,
        "TargetUserName=lab-user03;TargetDomainName=LABWS",
    );
    assert_eq!(v["account"], "lab-user03");
    assert_eq!(v["details"], json!(["Caller computer: LABWS"]));
    let (_, v) = row(
        4781,
        false,
        "OldTargetUserName=lab-old;NewTargetUserName=lab-new;TargetDomainName=LAB",
    );
    assert_eq!(v["account"], r"LAB\lab-new");
    assert_eq!(v["details"], json!(["Old name: lab-old"]));
}

#[test]
fn group_and_directory_changes_name_the_changed_object() {
    let (table, v) = row(
        4728,
        false,
        &format!(
            "MemberName=CN=lab-user01,DC=lab,DC=test;MemberSid=S-1-5-21-1-2-3-1105;TargetUserName=Domain Admins;TargetDomainName=LAB;TargetSid=S-1-5-21-1-2-3-512;{SUBJECT}"
        ),
    );
    assert_eq!(table, GROUPS);
    assert_eq!(v["action"], "Member added");
    assert_eq!(v["kind"], "Global security");
    assert_eq!(v["group"], r"LAB\Domain Admins");
    assert_eq!(v["member"], "CN=lab-user01,DC=lab,DC=test");

    let changed = |attribute: &str, value: &str| {
        row(
            5136,
            false,
            &format!(
                "{SUBJECT};DSType=%%14676;ObjectDN=CN=x,DC=lab,DC=test;ObjectClass=user;AttributeLDAPDisplayName={attribute};AttributeValue={value};OperationType=%%14674"
            ),
        )
    };
    let (table, v) = changed("description", "Lab text");
    assert_eq!(table, CHANGES);
    assert_eq!(v["action"], "Attribute value added");
    assert_eq!(v["object"], "CN=x,DC=lab,DC=test");
    assert_eq!(v["value"], "Lab text");
    assert_eq!(changed("objectGUID", "%%14672").1["value"], "Binary value");
    assert_eq!(changed("pwdLastSet", "123").1["value"], "123");
    for name in [
        "msDS-KeyCredentialLink",
        "ms-Mcs-AdmPwd",
        "msDS-ManagedPassword",
        "unicodePwd",
        "trustAuthIncoming",
        "currentValue",
    ] {
        assert_eq!(changed(name, "LabPlanted").1["value"], xml::WITHHELD);
    }
    let long = "ż".repeat(LONGEST + 1);
    let v = changed("info", &long).1;
    assert_eq!(v["value"].as_str().unwrap().chars().count(), LONGEST + 1);

    let (_, v) = row(
        5139,
        false,
        "OldObjectDN=CN=a,DC=lab;NewObjectDN=CN=a,OU=b,DC=lab",
    );
    assert_eq!(v["object"], "CN=a,DC=lab");
    assert_eq!(v["moved_to"], "CN=a,OU=b,DC=lab");
    let (_, v) = row(
        4719,
        false,
        "SubcategoryGuid={0CCE923C-69AE-11D9-BED3-505054503030};AuditPolicyChanges=%%8448, %%8450",
    );
    assert_eq!(
        v["details"],
        json!([
            "Subcategory: Directory Service Changes",
            "Success is no longer recorded",
            "Failure is no longer recorded"
        ])
    );
    assert_eq!(
        row(LOG_CLEARED, false, "").1["action"],
        "Security log cleared"
    );
}

#[test]
fn a_request_for_all_changes_is_marked() {
    let (table, v) = row(
        4662,
        false,
        &format!(
            "{SUBJECT};ObjectServer=DS;ObjectType=%{{19195a5b-6da0-11d0-afd3-00c04fd930c9}};ObjectName=DC=lab,DC=test;AccessMask=0x100;Properties=%%7688 {{1131F6AD-9C07-11D1-F79F-00C04FC2DCD2}} {{19195a5b-6da0-11d0-afd3-00c04fd930c9}}"
        ),
    );
    assert_eq!(table, ACCESS);
    assert_eq!(v["reads_all"], true);
    assert_eq!(v["rights"], json!(["Replicating Directory Changes All"]));
    assert_eq!(v["access"], json!(["Extended right"]));
    assert_eq!(v["class"], "domainDNS");
    let (_, v) = row(4662, false, "Properties={broken;AccessMask=x");
    assert_eq!(v["reads_all"], false);
}

#[test]
fn a_switched_off_audit_policy_is_a_possible_gap() {
    let on = audit::Setting {
        success: true,
        failure: true,
    };
    let mut set: Vec<_> = SUBCATEGORIES
        .iter()
        .map(|_| audit::Setting { ..on })
        .collect();
    set[0].failure = false;
    set[1] = audit::Setting {
        success: false,
        failure: false,
    };
    set[4].failure = false;
    let counts = HashMap::from([(4768, 3), (4771, 1)]);
    let rows = policy(Some(&set), &counts);
    assert_eq!(rows[0]["state"], "Possible gap");
    assert_eq!(rows[0]["missing"], "Failed ticket requests at sign-in");
    assert_eq!(rows[0]["found"], 4);
    assert_eq!(rows[1]["setting"], "No Auditing");
    assert_eq!(rows[1]["missing"], "Requests for service tickets");
    assert_eq!(rows[2]["state"], "Recorded");
    // Nothing is recorded for a failure there, so its absence is no gap.
    assert_eq!(rows[4]["state"], "Recorded");
    let rows = policy(None, &counts);
    assert!(rows.iter().all(|r| r["state"] == "Unknown"));
}

#[test]
fn queries_ask_for_every_event_once() {
    let queries = queries();
    let mut asked: Vec<u16> = Vec::new();
    for q in &queries {
        let ids: Vec<u16> = q
            .split("EventID=")
            .skip(1)
            .map(|p| {
                p.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .unwrap()
            })
            .collect();
        assert!(ids.len() <= 20);
        asked.extend(ids);
    }
    asked.sort_unstable();
    let known: Vec<u16> = (0..u16::MAX).filter(|id| table_of(*id).is_some()).collect();
    assert_eq!(asked, known);
    assert!(known.iter().all(|id| !action(*id).is_empty()));
    assert_eq!(guid(0x0cce_923c)[..4], [0x3c, 0x92, 0xce, 0x0c]);
}

#[test]
fn other_events_are_left_out() {
    assert!(Entry::read(&event(4624, false, "")).is_none());
    let foreign = xml::parse(
        "<Event><System><Provider Name='Other'/><EventID>4768</EventID></System></Event>",
    )
    .unwrap();
    assert!(Entry::read(&foreign).is_none());
}

#[test]
fn a_saved_log_is_read_and_a_damaged_one_reported() {
    let d = sample::dir("dc-events");
    let events = [
        a(
            1,
            4720,
            0,
            &[
                ("TargetUserName", "lab-user09"),
                ("TargetDomainName", "LAB"),
                ("SubjectUserName", "admin-lab"),
            ],
        ),
        a(
            2,
            4732,
            1,
            &[
                ("TargetUserName", "Administrators"),
                ("MemberSid", "S-1-5-21-1-2-3-1109"),
            ],
        ),
        a(3, 4624, 2, &[("TargetUserName", "lab-user09")]),
    ];
    let mut file = sample::file_header(1, 4, 0);
    file.extend(sample::chunk_of(&acc_records(&events)));
    let path = sample::write(&d, "Security.evtx", &file);
    let v = self::events(&path.display().to_string()).unwrap();
    let t = &v["tables"];
    assert_eq!(t[ACCOUNTS][0]["account"], r"LAB\lab-user09");
    assert_eq!(t[GROUPS][0]["member_sid"], "S-1-5-21-1-2-3-1109");
    assert_eq!(t[SIGN_INS].as_array().unwrap().len(), 0);
    assert_eq!(t[POLICY][3]["found"], 1);
    assert_eq!(t[POLICY][3]["state"], "Unknown");
    assert_eq!(v["state"], "ok", "{v}");
    assert_eq!(std::fs::read(&path).unwrap(), file);

    file.truncate(file.len() - 30_000);
    let path = sample::write(&d, "cut.evtx", &file);
    let v = self::events(&path.display().to_string()).unwrap();
    assert_ne!(v["state"], "ok", "{v}");
    let v = self::events(&path.with_file_name("none.evtx").display().to_string()).unwrap();
    assert_ne!(v["state"], "ok");
    assert_eq!(page::find("directoryevents").unwrap().tabs.len(), 6);
}
