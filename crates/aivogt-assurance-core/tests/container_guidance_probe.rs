use aivogt_assurance_core::{
    engine::{scan_repository, ScanOptions},
    model::{AssuranceReport, ResourceLimits, RuleOutcome},
    validate_report_str,
};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn scan(files: &[(&str, &str)]) -> AssuranceReport {
    scan_with_limits(files, ResourceLimits::default())
}
fn scan_with_limits(files: &[(&str, &str)], limits: ResourceLimits) -> AssuranceReport {
    let f = Fixture(std::env::temp_dir().join(format!(
        "vorhem_container_guidance_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fs::create_dir(&f.0).unwrap();
    let git = |args: &[&str]| {
        let o = Command::new("git")
            .current_dir(&f.0)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{args:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Fixture"]);
    git(&["config", "user.email", "fixture@example.invalid"]);
    for (path, content) in files {
        let p = f.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        #[cfg(unix)]
        if let Some(target) = content.strip_prefix("@symlink:") {
            std::os::unix::fs::symlink(target, p).unwrap();
            continue;
        }
        if *content == "@binary" {
            fs::write(p, [0xff, 0x00, 0x80]).unwrap();
        } else {
            fs::write(p, content).unwrap();
        }
    }
    fs::write(f.0.join("README.fixture"), "fixture").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "synthetic"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let r = scan_repository(&ScanOptions {
        repo_path: f.0.clone(),
        commit_sha: sha,
        repo_name_override: Some("example-org/container-guidance".into()),
        repository_id: None,
        limits: limits.clone(),
    });
    let raw = serde_json::to_string(&r).unwrap();
    validate_report_str(&raw).unwrap();
    let verified = aivogt_assurance_core::source_verify::verify_source_report(&f.0, &raw, &limits);
    if limits != ResourceLimits::default()
        && matches!(
            r.assessment.status,
            aivogt_assurance_core::model::AssessmentStatus::Incomplete
        )
    {
        assert!(matches!(
            verified,
            Err(aivogt_assurance_core::source_verify::SourceVerificationError::Incomplete)
        ));
    } else {
        verified.unwrap();
    }
    r
}

fn outcome(r: &AssuranceReport, id: &str) -> RuleOutcome {
    r.rules.iter().find(|r| r.rule_id == id).unwrap().outcome
}

const D: &str = "Dockerfile";
const U: &str = "VORHEM-REPO-011";
const G: &str = "VORHEM-REPO-012";
#[test]
fn strict_user_spec() {
    for (user, expected) in [
        ("1000", RuleOutcome::Pass),
        ("app", RuleOutcome::Pass),
        ("root", RuleOutcome::Fail),
        ("0000", RuleOutcome::Fail),
        ("1000:root", RuleOutcome::Pass),
        ("0:1000", RuleOutcome::Fail),
        (":app", RuleOutcome::Unverified),
        ("app:", RuleOutcome::Unverified),
        ("app:group:other", RuleOutcome::Unverified),
        ("app:foo bar", RuleOutcome::Unverified),
        ("184467440737095516160", RuleOutcome::Unverified),
        ("-1", RuleOutcome::Unverified),
        (".", RuleOutcome::Unverified),
        ("$APP", RuleOutcome::Unverified),
    ] {
        let file = format!("FROM alpine:3\nUSER {user}\n");
        assert_eq!(outcome(&scan(&[(D, &file)]), U), expected, "{user}");
    }
}
#[test]
fn final_stage_and_unsupported_syntax() {
    for (file, expected) in [
        (
            "FROM alpine:3 AS base\nUSER app\nFROM base\n",
            RuleOutcome::Pass,
        ),
        (
            "FROM alpine:3 AS base\nUSER app\nFROM alpine:3\n",
            RuleOutcome::Fail,
        ),
        (
            "FROM alpine:3 AS base\nUSER app\nFROM alpine:3 AS BASE\nUSER app\n",
            RuleOutcome::Unverified,
        ),
        (
            "FROM alpine:3 malformed\nUSER app\n",
            RuleOutcome::Unverified,
        ),
        (
            "FROM --platform= alpine:3\nUSER app\n",
            RuleOutcome::Unverified,
        ),
        (
            "FROM --platform=$BUILDPLATFORM alpine:3 AS build\nUSER app\n",
            RuleOutcome::Pass,
        ),
        ("FROM alpine:3\nUSER app\\\n", RuleOutcome::Unverified),
        ("FROM alpine:3\nUSER \\\n  app\n", RuleOutcome::Pass),
        (
            "FROM alpine:3\nRUN <<EOF\nUSER app\nEOF\n",
            RuleOutcome::Unverified,
        ),
        (
            "# escape=`\nFROM alpine:3\nUSER app\n",
            RuleOutcome::Unverified,
        ),
        (
            "# syntax=example/frontend:1\nFROM alpine:3\nUSER app\n",
            RuleOutcome::Unverified,
        ),
        (
            "# syntax=docker/dockerfile:1\nFROM alpine:3\nUSER app\n",
            RuleOutcome::Pass,
        ),
        (
            "RUN echo x\nFROM alpine:3\nUSER app\n",
            RuleOutcome::Unverified,
        ),
    ] {
        assert_eq!(outcome(&scan(&[(D, file)]), U), expected, "{file}");
    }
}
#[test]
fn dockerfile_selection() {
    let file = "FROM alpine:3\nUSER app\n";
    assert_eq!(outcome(&scan(&[]), U), RuleOutcome::NotApplicable);
    assert_eq!(
        outcome(&scan(&[("dockerfile", file)]), U),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome(&scan(&[(D, file), ("dockerfile", file)]), U),
        RuleOutcome::Unverified
    );
    #[cfg(unix)]
    {
        assert_eq!(
            outcome(&scan(&[(D, "@symlink:fixture.txt")]), U),
            RuleOutcome::Unverified
        );
        assert_eq!(
            outcome(
                &scan(&[(D, file), ("dockerfile", "@symlink:Dockerfile")]),
                U
            ),
            RuleOutcome::Unverified
        );
    }
    assert_eq!(
        outcome(
            &scan(&[
                (D, file),
                ("build/Dockerfile", "FROM alpine:3\nUSER root\n")
            ]),
            U
        ),
        RuleOutcome::Partial
    );
}
#[test]
fn conventional_guidance_presence_only() {
    for (files, expected) in [
        (
            vec![("README.md", ""), ("CONTRIBUTING.md", "")],
            RuleOutcome::Pass,
        ),
        (
            vec![
                ("docs/README.md", "read"),
                ("docs/CONTRIBUTING.md", "contrib"),
            ],
            RuleOutcome::Pass,
        ),
        (
            vec![
                (".github/README.md", "read"),
                (".github/CONTRIBUTING.md", "contrib"),
            ],
            RuleOutcome::Pass,
        ),
        (
            vec![("readme.md", "read"), ("contributing.md", "contrib")],
            RuleOutcome::Pass,
        ),
        (
            vec![
                ("README.md", "read"),
                ("readme.md", "read"),
                ("CONTRIBUTING.md", "contrib"),
            ],
            RuleOutcome::Unverified,
        ),
        (vec![("README.md", "read")], RuleOutcome::Partial),
        (
            vec![
                ("examples/README.md", "read"),
                ("examples/CONTRIBUTING.md", "contrib"),
            ],
            RuleOutcome::Fail,
        ),
        (vec![], RuleOutcome::Fail),
    ] {
        assert_eq!(outcome(&scan(&files), G), expected);
    }
}
#[cfg(unix)]
#[test]
fn excluded_guidance_is_uncertainty_not_presence() {
    assert_eq!(
        outcome(
            &scan(&[
                ("README.md", "read"),
                ("CONTRIBUTING.md", "contrib"),
                (".github/README.md", "@symlink:../README.md")
            ]),
            G
        ),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome(
            &scan(&[
                ("README.md", "read"),
                ("CONTRIBUTING.md", "contrib"),
                ("readme.md", "@symlink:README.md")
            ]),
            G
        ),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome(
            &scan(&[
                ("README.md", "read"),
                ("CONTRIBUTING.md", "contrib"),
                ("extra", "@symlink:README.md")
            ]),
            G
        ),
        RuleOutcome::Pass
    );
}

#[test]
fn mixed_container_failure_preserves_unreadable_evidence() {
    use aivogt_assurance_core::model::EvidenceDisposition;
    let r = scan(&[
        (D, "FROM alpine:3\nUSER root\n"),
        ("build/Dockerfile", "@binary"),
    ]);
    let rule = r
        .rules
        .iter()
        .find(|r| r.rule_id == "VORHEM-REPO-015")
        .unwrap();
    assert_eq!(rule.outcome, RuleOutcome::Fail);
    assert!(r
        .evidence
        .iter()
        .filter(|e| rule.evidence_refs.contains(&e.evidence_id))
        .all(|e| e.disposition == EvidenceDisposition::Accepted));
    assert!(r.evidence.iter().any(|e| e.rule_id == rule.rule_id
        && e.disposition != EvidenceDisposition::Accepted
        && !rule.evidence_refs.contains(&e.evidence_id)));
}

const H: &str = "VORHEM-REPO-015";
const I: &str = "VORHEM-REPO-016";

#[test]
fn hygiene_image_stage_and_reference_policy() {
    let digest = "a".repeat(64);
    for (input, expected) in [
        ("FROM alpine\nUSER app\n".into(), RuleOutcome::Fail),
        (
            "FROM registry.example:5000/alpine\nUSER app\n".into(),
            RuleOutcome::Fail,
        ),
        (
            "FROM registry.example:5000/alpine:3\nUSER app\n".into(),
            RuleOutcome::Pass,
        ),
        (
            "FROM --platform=linux/amd64 alpine:latest\nUSER app\n".into(),
            RuleOutcome::Fail,
        ),
        (
            format!("FROM alpine:latest@sha256:{digest}\nUSER app\n"),
            RuleOutcome::Pass,
        ),
        (
            "FROM alpine@sha256:short\nUSER app\n".into(),
            RuleOutcome::Unverified,
        ),
        ("FROM ${BASE}\nUSER app\n".into(), RuleOutcome::Unverified),
        (
            "FROM alpine:3 AS base\nUSER app\nFROM base\n".into(),
            RuleOutcome::Pass,
        ),
        (
            "FROM alpine:3 AS base\nUSER app\nFROM alpine:3\n".into(),
            RuleOutcome::Fail,
        ),
        ("FROM alpine:3\nUSER 0000\n".into(), RuleOutcome::Fail),
        (
            "FROM alpine:3\nUSER $USER\n".into(),
            RuleOutcome::Unverified,
        ),
        ("FROM alpine:3\nUSER app:\n".into(), RuleOutcome::Unverified),
    ] {
        assert_eq!(outcome(&scan(&[(D, &input)]), H), expected, "{input}");
    }
}

#[test]
fn literal_pipeline_not_text_substring() {
    for (line, expected) in [
        ("RUN curl x|sh", RuleOutcome::Fail),
        ("RUN wget x | tee x | /bin/bash", RuleOutcome::Fail),
        ("RUN echo ok && 'curl' x | 'sh'", RuleOutcome::Fail),
        ("RUN curl x \\\n | sh", RuleOutcome::Fail),
        (r#"RUN ["sh","-c","curl x | sh"]"#, RuleOutcome::Fail),
        ("RUN echo 'curl x | sh'", RuleOutcome::Pass),
        ("RUN echo curl | sh", RuleOutcome::Pass),
        ("RUN curl-wrapper x | sh", RuleOutcome::Pass),
        ("RUN echo ok # curl x | sh", RuleOutcome::Pass),
        ("LABEL note='curl x | sh'", RuleOutcome::Pass),
        ("RUN sh -c 'curl x | sh'", RuleOutcome::Unverified),
        ("RUN curl x | sh &&", RuleOutcome::Unverified),
        ("RUN", RuleOutcome::Unverified),
        ("RUN <<EOF\ncurl x | sh\nEOF", RuleOutcome::Unverified),
        (
            r#"SHELL ["powershell","-Command"]"#,
            RuleOutcome::Unverified,
        ),
    ] {
        let docker = format!("FROM alpine:3\nUSER app\n{line}\n");
        assert_eq!(outcome(&scan(&[(D, &docker)]), H), expected, "{line}");
    }
}

#[test]
fn compose_security_fields_are_typed_and_scoped() {
    for (body, expected) in [
        (
            "services: {app: {image: alpine, privileged: true}}",
            RuleOutcome::Fail,
        ),
        (
            "services: {app: {image: alpine, privileged: false}}",
            RuleOutcome::Pass,
        ),
        (
            "services: {app: {image: alpine, privileged: 'true'}}",
            RuleOutcome::Unverified,
        ),
        (
            "services: {app: {image: alpine, privileged: trueish}}",
            RuleOutcome::Unverified,
        ),
        (
            "services: {app: {image: alpine, environment: {privileged: true}}}",
            RuleOutcome::Pass,
        ),
        (
            "services: {app: {privileged: false, privileged: true}}",
            RuleOutcome::Unverified,
        ),
        (
            "services: {app: {privileged: !!bool true}}",
            RuleOutcome::Unverified,
        ),
        (
            "services: {app: {extends: {service: base}}}",
            RuleOutcome::Unverified,
        ),
        (
            "include: [other.yaml]\nservices: {app: {image: alpine}}",
            RuleOutcome::Unverified,
        ),
        ("services: [app]", RuleOutcome::Unverified),
    ] {
        assert_eq!(
            outcome(&scan(&[("compose.yaml", body)]), I),
            expected,
            "{body}"
        );
    }
}

#[test]
fn kubernetes_security_context_scope_and_types() {
    for (body, expected) in [
        ("securityContext: {privileged: true}", RuleOutcome::Fail),
        (
            "securityContext: {allowPrivilegeEscalation: true}",
            RuleOutcome::Fail,
        ),
        ("securityContext: {runAsUser: 0}", RuleOutcome::Fail),
        ("securityContext: {runAsUser: '0'}", RuleOutcome::Unverified),
        (
            "securityContext: {runAsUser: 1000, privileged: false}",
            RuleOutcome::Pass,
        ),
        (
            "env: [{name: privileged, value: 'true'}]",
            RuleOutcome::Pass,
        ),
        (
            "securityContext: {Privileged: true}",
            RuleOutcome::Unverified,
        ),
    ] {
        let pod=format!("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      image: alpine\n      {body}\n");
        assert_eq!(
            outcome(&scan(&[("k8s/pod.yaml", &pod)]), I),
            expected,
            "{body}"
        );
    }
    assert_eq!(outcome(&scan(&[("k8s/job.yaml","apiVersion: batch/v1\nkind: Job\nspec:\n  template:\n    spec:\n      containers: [{name: app}]\n      initContainers: [{name: init, securityContext: {privileged: true}}]")]),I),RuleOutcome::Fail);
    assert_eq!(
        outcome(
            &scan(&[(
                "k8s/config.yaml",
                "apiVersion: v1\nkind: ConfigMap\ndata: {privileged: 'true'}"
            )]),
            I
        ),
        RuleOutcome::Unverified
    );
}

#[test]
fn terraform_literal_ingress_scope_only() {
    for (body, expected) in [
        (
            "ingress { cidr_blocks = [\"0.0.0.0/0\"] }",
            RuleOutcome::Fail,
        ),
        (
            "ingress { cidr_blocks = [\"10.0.0.0/8\", \"0.0.0.0/0\"] }",
            RuleOutcome::Fail,
        ),
        (
            "egress { cidr_blocks = [\"0.0.0.0/0\"] }",
            RuleOutcome::Pass,
        ),
        (
            "ingress { cidr_blocks = var.cidrs }",
            RuleOutcome::Unverified,
        ),
        (
            "ingress { cidr_blocks = [\"0.0.0.0/0\"] from_port = 80 }",
            RuleOutcome::Unverified,
        ),
        (
            "# cidr_blocks = [\"0.0.0.0/0\"]\n  ingress { cidr_blocks = [\"10.0.0.0/8\"] }",
            RuleOutcome::Pass,
        ),
    ] {
        let tf = format!("resource \"aws_security_group\" \"g\" {{\n  {body}\n}}\n");
        assert_eq!(
            outcome(&scan(&[("infra/main.tf", &tf)]), I),
            expected,
            "{body}"
        );
    }
    assert_eq!(outcome(&scan(&[("infra/main.tf","resource \"aws_vpc_security_group_ingress_rule\" \"g\" { cidr_ipv4 = \"0.0.0.0/0\" }")]),I),RuleOutcome::Fail);
    assert_eq!(
        outcome(&scan(&[("vercel.json", "{}")]), I),
        RuleOutcome::Unverified
    );
}

#[cfg(unix)]
#[test]
fn excluded_and_mixed_iac_candidates_are_not_false_passes() {
    use aivogt_assurance_core::model::EvidenceDisposition;
    assert_eq!(
        outcome(
            &scan(&[("compose.yaml", "@symlink:target"), ("target", "fixture")]),
            I
        ),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome(
            &scan(&[("Compose.yaml", "services: {app: {image: alpine}}")]),
            I
        ),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome(&scan(&[("dockerfile", "FROM alpine:3\nUSER app")]), H),
        RuleOutcome::Unverified
    );
    let r = scan(&[
        ("compose.yaml", "services: {app: {privileged: true}}"),
        ("k8s/other.yaml", "@binary"),
    ]);
    let rule = r.rules.iter().find(|r| r.rule_id == I).unwrap();
    assert_eq!(rule.outcome, RuleOutcome::Fail);
    assert!(r
        .evidence
        .iter()
        .filter(|e| rule.evidence_refs.contains(&e.evidence_id))
        .all(|e| e.disposition == EvidenceDisposition::Accepted));
    assert!(r.evidence.iter().any(|e| e.rule_id == I
        && e.disposition != EvidenceDisposition::Accepted
        && !rule.evidence_refs.contains(&e.evidence_id)));
}

#[test]
fn malformed_registry_references_do_not_establish_hygiene() {
    for image in [
        "ALPINE:3",
        "registry.example:bad/alpine:3",
        "alpine:-bad",
        "alpine:3@sha256:bad",
    ] {
        let source = format!("FROM {image}\nUSER app\n");
        assert_eq!(
            outcome(&scan(&[(D, &source)]), H),
            RuleOutcome::Unverified,
            "{image}"
        );
    }
}

#[test]
fn bounded_container_and_iac_declarations_do_not_pass_when_over_limits() {
    let line_limit = ResourceLimits {
        max_logical_lines: 2,
        ..ResourceLimits::default()
    };
    let r = scan_with_limits(
        &[
            (D, "FROM alpine:3\nUSER app\nRUN echo ok\n"),
            ("compose.yaml", "services:\n  app:\n    image: alpine:3\n"),
        ],
        line_limit,
    );
    assert_eq!(outcome(&r, H), RuleOutcome::Unverified);
    assert_eq!(outcome(&r, I), RuleOutcome::Unverified);
    let depth_limit = ResourceLimits {
        max_nesting_depth: 1,
        ..ResourceLimits::default()
    };
    let r=scan_with_limits(&[("infra/main.tf","resource \"aws_security_group\" \"g\" {\n  ingress { cidr_blocks = [\"10.0.0.0/8\"] }\n}\n")],depth_limit);
    assert_eq!(outcome(&r, I), RuleOutcome::Unverified);
}

#[test]
fn source_names_do_not_block_container_inventory() {
    let good = "FROM alpine:3\nUSER app\n";
    for path in [
        "crates/core/src/parsers/dockerfile.rs",
        "src/dockerfile.py",
        "src/dockerfile.ts",
    ] {
        let r = scan(&[(path, "source code")]);
        for id in [U, H] {
            assert_eq!(outcome(&r, id), RuleOutcome::NotApplicable, "{path}");
        }
        let r = scan(&[(D, good), (path, "source code")]);
        for id in [U, H] {
            assert_eq!(outcome(&r, id), RuleOutcome::Pass, "{path}");
        }
    }
    for path in ["Dockerfile.dev", "build.Dockerfile", "Dockerfile.rs"] {
        let r = scan(&[(path, good)]);
        for id in [U, H] {
            assert_eq!(outcome(&r, id), RuleOutcome::Pass, "{path}");
        }
    }
    for path in ["dockerfile.dev", "build.dockerfile", "DOCKERFILE"] {
        let r = scan(&[(path, good)]);
        for id in [U, H] {
            assert_eq!(outcome(&r, id), RuleOutcome::Unverified, "{path}");
        }
    }
    // True regular collision, even if the lowercase path looks like source.
    #[cfg(target_os = "linux")]
    {
        let r = scan(&[("Dockerfile.rs", good), ("dockerfile.rs", "source")]);
        for id in [U, H] {
            assert_eq!(outcome(&r, id), RuleOutcome::Unverified);
        }
        let r = scan(&[
            ("Dockerfile.rs", good),
            ("dockerfile.rs", "@symlink:Dockerfile.rs"),
        ]);
        for id in [U, H] {
            assert_eq!(outcome(&r, id), RuleOutcome::Unverified);
        }
        let r = scan(&[("Dockerfile.dev", "@symlink:README.fixture")]);
        for id in [U, H] {
            assert_eq!(outcome(&r, id), RuleOutcome::Unverified);
        }
    }
}

#[test]
fn json_shell_preserves_command_boundary_and_continuation() {
    for (script, expected) in [
        ("echo preparing\ncurl x | sh", RuleOutcome::Fail),
        ("echo preparing # comment\ncurl x | sh", RuleOutcome::Fail),
        ("# setup\ncurl x | sh", RuleOutcome::Fail),
        ("curl x |\n sh", RuleOutcome::Fail),
        ("curl x | # continue\n sh", RuleOutcome::Fail),
        ("cur\\\nl x | sh", RuleOutcome::Fail),
        ("echo ok &&\ncurl x | sh", RuleOutcome::Fail),
        ("echo \"preparing\ncurl x | sh\"", RuleOutcome::Pass),
        ("echo val#tag\necho done", RuleOutcome::Pass),
        ("echo preparing # curl x | sh\necho done", RuleOutcome::Pass),
        ("echo preparing\n", RuleOutcome::Pass),
        ("curl x\nsh script.sh", RuleOutcome::Pass),
        ("echo preparing\n| sh", RuleOutcome::Unverified),
        ("echo $(curl x)\necho safe", RuleOutcome::Unverified),
        ("! curl x | sh", RuleOutcome::Unverified),
    ] {
        let run = serde_json::to_string(&["sh", "-c", script]).unwrap();
        let docker = format!("FROM alpine:3\nRUN {run}\nUSER app\n");
        assert_eq!(outcome(&scan(&[(D, &docker)]), H), expected, "{script:?}");
    }
}
