"""Run the deployment and rollback scripts with only file-backed fake services."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


BG = Path(__file__).resolve().parents[1]
SHA = "123456789abc0123456789"
REDACTED_FIXTURE = "sensitive-snapshot-fixture"

# This executable impersonates Docker, curl, sleep and flock. It does not
# spawn any services, read deployment credentials, or open a socket.
FAKE = r'''#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
f=Path(os.environ["STUB_STATE"]);s=json.loads(f.read_text());a=sys.argv[1:]
program=Path(sys.argv[0]).name
def end(rc=0,out=None):
    f.write_text(json.dumps(s))
    if out is not None: print(out)
    sys.exit(rc)
def mark(x): s["trace"].append(x)
def choose(c):
    mode=s[c]["mode"]
    other="green" if c=="blue" else "blue"
    s[c]["running"]=True
    s[c]["starts"]=s[c].get("starts",0)+1
    s[c]["phase"]=("off" if mode=="off" else "prepared" if mode!="legacy" and s[other]["phase"]=="handoff" else "active")
if program in ("sleep","flock"):end()
if program=="curl":
    c=s["route"]
    if s["fail"].get("public_health")==c:
        s["fail"].pop("public_health")
        if s["fail"].get("fence_on_failed_cut"):s["blue"]["phase"]="fenced"
        end(1)
    observed=s["fail"].get("wrong_build")
    sha=s[observed]["image"].split(":")[-1] if observed else s[c]["image"].split(":")[-1]
    end(0 if s[c]["running"] else 1,json.dumps({"status":"ok","build_sha":sha},separators=(",",":")))
if a[0]=="build":mark("build");end(0,"fake-image")
if a[0]=="images":end()
if a[0]=="tag":mark("tag");end()
if a[0]=="container" and a[1]=="inspect":end(0 if s[a[2].split("-")[-1]]["exists"] else 1)
if a[0]=="inspect":
    key=a[a.index("-f")+1]; name=a[-1]
    if key=="{{.Id}}" or key=="{{.Image}}":end(0,"sha256:111111111111test")
    c=name.split("-")[-1]
    if c not in ("blue","green") or not s[c]["exists"]:end(1)
    if key=="{{.State.StartedAt}}":end(0,"current-boot")
    if key=="{{.Id}}/{{.State.StartedAt}}":end(0,c+"-boot"+str(s[c].get("starts",0)))
    if key=="{{.State.Running}}":end(0,"true" if s[c]["running"] else "false")
    if key=="{{.Config.Image}}":end(0,s[c]["image"])
    raise AssertionError(a)
if a[0]=="run":
    c=a[a.index("--name")+1].split("-")[-1]
    assert "CODEX_ANTIDISTILL_CONTROL_DIR=/run/codex2api-handoff" in a and not s[c]["running"]
    assert "CODEX_REQUIRE_EXISTING_SETTINGS="+("0" if s.get("first_install") else "1") in a
    s[c].update(exists=True,image=a[-1],mode=s["new_mode"]);choose(c)
    if s["fail"].get("start"):s[c]["running"]=False;end(1)
    if s["fail"].get("phase"):s[c]["phase"]=s["fail"]["phase"]
    mark("start "+c);end()
if a[0]=="start":
    c=a[1].split("-")[-1];assert s[c]["exists"];choose(c);mark("start "+c);end()
if a[0]=="rm":
    c=a[-1].split("-")[-1];assert not s[c]["running"];s[c]["exists"]=False;mark("rm "+c);end()
if a[0]=="stop":
    c=a[-1].split("-")[-1];mark("stop "+c)
    if s["fail"].get("stop")==c:end(1)
    s[c]["running"]=False
    if s[c]["phase"]=="handoff":s[c]["phase"]="sealed"
    end()
if a[0]=="logs":
    assert a[1:3]==["--since","current-boot"]
    mark("legacy boot log")
    valid=not s["fail"].get("bad_legacy_log")
    end(0,"已加载持久化业务设置: ProxyURL=sensitive-snapshot-fixture" if valid else "读取系统设置失败")
if a[0]=="exec":
    if a[1]=="c2s-proxy":
        if "wget" in a:
            c=a[-1].split("codex2api-")[1].split(":")[0]
            ok=s[c]["running"] and s["fail"].get("health")!=c
            fields={"status":"ok","build_sha":s[c]["image"].split(":")[-1]}
            if s["fail"].get("no_probe")!=c:fields["settings_probe"]="v1"
            if s["fail"].get("wrong_candidate")==c:fields["build_sha"]="deadbeefdead"
            end(0 if ok else 1,json.dumps(fields,separators=(",",":")) if ok else "")
        if "reload" in a:
            upstream=(Path(os.environ["CODEX_BG_APP_DIR"])/"bg"/"upstream.conf").read_text()
            c=upstream.split("server codex2api-")[1].split(":")[0];s["route"]=c;mark("route "+c)
        end()
    index=2 if a[1]=="-i" else 1
    c=a[index].split("-")[-1]; cmd=a[index+1:];n=s[c]
    if not n["running"]:end(125)
    if cmd[0]=="wget":
        assert cmd[-1]=="http://127.0.0.1:8080/readyz"
        mark("settings "+c)
        i=s["trace"].count("settings "+c)
        if s["fail"].get("replace_at")==i:n["starts"]+=1
        if s["fail"].get("probe_failure_at")==i:end(1,"sensitive-snapshot-fixture")
        if s["fail"].get("invalid_probe")==c:end(0,"unready")
        end(0,"ready")
    if cmd[0]=="sh" and "test -S" in cmd[2]:
        if s["fail"].get("probe")==c:end(1)
        end(0,"absent" if n["mode"]=="legacy" else "present")
    if cmd[0]=="sh" and "CODEX_ANTIDISTILL_NAMESPACE" in cmd[2]:
        end(0,n.get("namespace","default"))
    if cmd[0]=="sh":
        assert "ADMIN_SECRET" in cmd[-1] and "http://127.0.0.1:8080/api/admin/anti-distillation/stats" in cmd[-1]
        if not s["authorized"]:sys.exit(1)
        print('{"fixture":"sensitive-snapshot-fixture"}')
        sys.exit(0)
    assert cmd[:2]==["/usr/local/bin/codex2api","--anti-distill-control"]
    op=cmd[2]
    if op=="status":
        if s["fail"].get("status")==c:end(0,"invalid")
        end(0,json.dumps({"mode":n["mode"],"phase":n["phase"],"quality":"cold","writer_token":n.get("token",11),"prepared_seq":7 if n["phase"]=="prepared" else 0}))
    mark(op+" "+c)
    if op=="import-legacy":
        assert len(cmd)==5 and "sensitive-snapshot-fixture" not in cmd
        import datetime
        datetime.datetime.strptime(cmd[4],"%Y-%m-%dT%H:%M:%SZ")
        raw=sys.stdin.read()
        if "sensitive-snapshot-fixture" not in raw:end(1)
        end()
    if op=="begin":assert n["phase"]=="active";n["phase"]="handoff"
    elif op=="cancel": assert n["phase"] in ("handoff","sealed","active");n["phase"]="active"
    elif op=="prepare":
        assert n["phase"]=="prepared"
        if s["fail"].get("prepare")==c:end(1)
    elif op=="promote":
        if s["fail"].get("promote"):end(1)
        other="green" if c=="blue" else "blue";assert n["phase"]=="prepared" and not s[other]["running"] and s[other]["phase"]=="sealed";n["phase"]="active"
    elif op=="abandon":
        other="green" if c=="blue" else "blue";assert not s[other]["running"] and s["route"]==c
        if not s.get("expired"):end(1)
        n["phase"]="active"
    else:raise AssertionError(op)
    end()
raise AssertionError((program,a))
'''


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        app = self.app = Path(self.tmp.name)
        self.bg = app / "bg"
        self.bg.mkdir()
        (app / "releases").mkdir()
        mocks = app / "stub-bin"
        mocks.mkdir()
        for name in ("docker", "curl", "sleep", "flock"):
            (mocks / name).write_text(FAKE)
            (mocks / name).chmod(0o755)
        self.state = app / "state.json"
        self.env = dict(os.environ, CODEX_BG_APP_DIR=str(app), STUB_STATE=str(self.state),
                        PATH=str(mocks) + os.pathsep + os.environ["PATH"])
        (self.bg / "active").write_text("blue\n")
        (self.bg / "upstream.conf").write_text("upstream c2s_app { server codex2api-blue:8080; }\n")
        (self.bg / "version_history").write_text("")
        self.write(dict(blue=dict(exists=True,running=True,mode="shadow",phase="active",image="codex2api-sw:abcdef123456"),
                        green=dict(exists=True,running=False,mode="shadow",phase="idle",image="codex2api-sw:aaaaaaaaaaaa"),
                        new_mode="shadow",route="blue",authorized=True,fail={},trace=[]))

    def read(self):
        return json.loads(self.state.read_text())

    def write(self, state):
        self.state.write_text(json.dumps(state))

    def invoke(self, script="deploy.sh", success=True):
        args = ["bash", str(BG / script)]
        if script == "deploy.sh":
            args += [SHA, str(self.app)]
        proc = subprocess.run(args, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, timeout=25)
        self.assertEqual(success, proc.returncode == 0, proc.stdout)
        self.assertNotIn(REDACTED_FIXTURE, proc.stdout)
        return proc.stdout

    def ordered(self, expected):
        trace = self.read()["trace"]
        start = 0
        for step in expected:
            self.assertIn(step, trace[start:], trace)
            start = trace.index(step, start) + 1

    def test_settings_gate_before_load_switch_and_drain(self):
        for n in (1,2,3):
            with self.subTest(n=n):
                s=self.read();s["trace"]=[];s["fail"]={"probe_failure_at":n};self.write(s)
                self.invoke(success=False)
                s=self.read()
                self.assertEqual(("blue","active",True,False),(s["route"],s["blue"]["phase"],s["blue"]["running"],s["green"]["running"]))
                self.assertNotIn("stop blue",s["trace"])
                if n<3:
                    self.assertNotIn("route green",s["trace"])
                else:
                    self.ordered(["route green","settings green","cancel blue","route blue","stop green"])
                self.assertFalse((self.bg/"handoff.pending").exists())

    def test_resumed_release_rechecks_settings(self):
        for step in ("switching", "retiring"):
            with self.subTest(step=step):
                s = self.read()
                s["blue"].update(phase="handoff")
                s["green"].update(running=True, phase="prepared", image="codex2api-sw:"+SHA[:12])
                s.update(trace=[], fail={"probe_failure_at": 1}, route="green" if step=="retiring" else "blue")
                self.write(s)
                (self.bg/"active").write_text(s["route"]+"\n")
                (self.bg/"upstream.conf").write_text("upstream c2s_app { server codex2api-"+s["route"]+":8080; }\n")
                (self.bg/"handoff.pending").write_text(
                    f"deploy|{SHA}|blue|green|shadow|planned|V1|blue-boot0|green-boot0|{step}|shadow\n")
                self.invoke(success=False)
                s = self.read()
                self.ordered(["settings green", "cancel blue", "route blue", "stop green"])
                self.assertEqual(("blue", "active", True), (s["route"], s["blue"]["phase"], s["blue"]["running"]))
                for command in ("build", "stop blue", "route green", "promote green"):
                    self.assertNotIn(command, s["trace"])

    def test_replacement_during_settings_probe_is_not_stopped(self):
        s = self.read()
        s["fail"] = {"replace_at": 3}
        self.write(s)
        self.assertIn("identity changed", self.invoke(success=False))
        s = self.read()
        self.assertEqual("blue", s["route"])
        self.assertTrue(s["blue"]["running"] and s["green"]["running"])
        self.assertNotIn("stop blue", s["trace"])
        self.assertNotIn("stop green", s["trace"])
        self.assertTrue((self.bg/"handoff.pending").is_file())

    def test_no_unverified_candidate_can_receive_traffic(self):
        for key in ("no_probe","invalid_probe","wrong_candidate"):
            with self.subTest(key=key):
                s=self.read();s.update(trace=[],fail={key:"green"});self.write(s)
                self.invoke(success=False)
                self.assertNotIn("route green",self.read()["trace"])
                self.assertTrue(self.read()["blue"]["running"])

    def test_legacy_rollback_requires_positive_current_boot_evidence(self):
        s=self.read();s["fail"]={"no_probe":"green","bad_legacy_log":True};self.write(s)
        self.invoke("rollback.sh",success=False)
        self.assertNotIn("route green",self.read()["trace"])
        s=self.read();s["fail"].pop("bad_legacy_log");self.write(s)
        self.invoke("rollback.sh")
        self.assertEqual("green",self.read()["route"])
        self.assertIn("legacy boot log",self.read()["trace"])

    def test_initial_deployment_allows_bootstrap(self):
        (self.bg/"active").unlink()
        (self.bg/"upstream.conf").write_text("")
        s=self.read();s["first_install"]=True;s["blue"].update(running=False,exists=False,phase="off");s.update(new_mode="off",route="none");self.write(s)
        self.invoke()
        self.assertEqual("blue",self.read()["route"])

    def test_upgrade_and_rollback(self):
        self.invoke()
        self.ordered(["begin blue","start green","prepare green","route green","stop blue","promote green"])
        self.invoke("rollback.sh")
        self.ordered(["promote green","begin green","start blue","prepare blue","route blue","stop green","promote blue"])
        self.assertEqual("blue", self.read()["route"])

    def test_first_upgrade_import_and_no_authorization(self):
        for authorized in (True,False):
            with self.subTest(authorized=authorized):
                s=self.read();s["blue"].update(mode="legacy",phase="active",running=True,starts=1 if authorized else 2)
                s["green"].update(running=False);s.update(trace=[],route="blue",authorized=authorized);self.write(s)
                (self.bg/"active").write_text("blue\n")
                (self.bg/"upstream.conf").write_text("server codex2api-blue:8080;\n")
                report=self.invoke()
                self.ordered(["start green","import-legacy green","route green","stop blue"])
                self.assertIn("historical snapshot" if authorized else "manually", report)
                self.assertNotIn("begin blue",self.read()["trace"])

    def test_repeat_after_legacy_capture_does_not_read_a_new_snapshot(self):
        s=self.read();s["blue"].update(mode="legacy",phase="active");s["fail"]["public_health"]="green";self.write(s)
        self.invoke(success=False)
        receipt=list((self.bg/"legacy-rank-captures").iterdir())
        self.assertEqual(1,len(receipt));self.assertIn("imported ",receipt[0].read_text())
        report=self.invoke()
        self.assertIn("without re-reading",report)
        self.assertEqual(1,self.read()["trace"].count("import-legacy green"))

    def test_supported_receiver_with_bad_status_or_wrong_phase_is_cancelled(self):
        s=self.read();s["fail"]["status"]="green";self.write(s);self.invoke(success=False)
        self.ordered(["begin blue","start green","cancel blue","stop green"])
        s=self.read();s["trace"]=[];s["fail"]={"phase":"active"};self.write(s);self.invoke(success=False)
        self.ordered(["begin blue","start green","cancel blue","stop green"])
        self.assertNotIn("route green",self.read()["trace"])

    def test_rollback_to_legacy_and_matching_off(self):
        s=self.read();s["green"].update(mode="legacy");self.write(s)
        self.invoke("rollback.sh");self.ordered(["begin blue","start green","cancel blue","route green","stop blue"])
        self.assertNotIn("promote green",self.read()["trace"])

    def test_both_off(self):
        s=self.read();s["blue"].update(mode="off",phase="off");s["new_mode"]="off";self.write(s)
        self.invoke();self.ordered(["start green","route green","stop blue"])
        self.assertNotIn("begin blue",self.read()["trace"])

    def test_failed_socket_probe_is_not_a_legacy_cutover(self):
        s=self.read();s["fail"]["probe"]="green";self.write(s)
        self.invoke(success=False);self.ordered(["begin blue","start green","cancel blue","stop green"])
        self.assertNotIn("route green",self.read()["trace"])

    def test_shadow_to_enforce_and_rollback_to_shadow(self):
        s=self.read();s["new_mode"]="enforce";self.write(s)
        self.invoke()
        self.ordered(["begin blue","start green","prepare green","route green","stop blue","promote green"])
        self.assertEqual(("enforce","active"),(self.read()["green"]["mode"],self.read()["green"]["phase"]))
        self.invoke("rollback.sh")
        self.ordered(["promote green","begin green","start blue","prepare blue","route blue","stop green","promote blue"])
        self.assertEqual(("shadow","active"),(self.read()["blue"]["mode"],self.read()["blue"]["phase"]))

    def test_disjoint_writer_fence_keeps_source(self):
        s=self.read();s["new_mode"]="enforce";s["green"]["token"]=14;self.write(s)
        self.invoke(success=False)
        self.ordered(["begin blue","start green","cancel blue","stop green"]);self.assertNotIn("route green",self.read()["trace"])

    def test_namespace_mismatch_keeps_source(self):
        s=self.read();s["new_mode"]="enforce";s["green"]["namespace"]="different";self.write(s)
        self.invoke(success=False)
        self.ordered(["begin blue","start green","cancel blue","stop green"])
        s=self.read();self.assertEqual(("blue","active",True),(s["route"],s["blue"]["phase"],s["blue"]["running"]))
        self.assertNotIn("route green",s["trace"])

    def test_failed_refresh_before_cutover_keeps_live_source(self):
        s=self.read();s["fail"]["prepare"]="green";self.write(s)
        self.invoke(success=False);self.ordered(["begin blue","start green","prepare green","cancel blue","stop green"])
        self.assertNotIn("route green",self.read()["trace"])

    def test_failed_cutover_restores_source(self):
        s=self.read();s["fail"]["public_health"]="green";self.write(s)
        self.invoke(success=False)
        self.ordered(["prepare green","route green","cancel blue","route blue","stop green"])
        self.assertFalse((self.bg/"handoff.pending").exists())

    def test_healthy_wrong_build_restores_source(self):
        s=self.read();s["fail"]["wrong_build"]="blue";self.write(s)
        self.invoke(success=False)
        self.ordered(["prepare green","route green","cancel blue","route blue","stop green"])

    def test_failed_promote_resumes_same_job_without_rebuilding(self):
        s=self.read();s["fail"]["promote"]=True;self.write(s)
        self.invoke(success=False)
        s=self.read();self.assertFalse(s["blue"]["running"]);self.assertEqual(s["route"],"green")
        self.assertEqual("prepared",s["green"]["phase"])
        self.invoke("rollback.sh",success=False)
        s=self.read();del s["fail"]["promote"];self.write(s)
        self.invoke()
        s=self.read()
        self.assertEqual(1,s["trace"].count("build"));self.assertEqual(1,s["trace"].count("stop blue"))
        self.assertEqual(1,s["trace"].count("begin blue"));self.assertEqual("active",s["green"]["phase"])

    def test_dirty_abandon_waits_for_expiry_and_is_automatic(self):
        s=self.read();s["fail"]["promote"]=True;self.write(s)
        self.invoke(success=False)
        self.assertEqual("prepared",self.read()["green"]["phase"])
        s=self.read();s["expired"]=True;self.write(s)
        report=self.invoke();self.assertIn("cold takeover",report)
        self.assertEqual(self.read()["green"]["phase"],"active")

    def test_no_takeover_if_old_reappears(self):
        s=self.read();s["fail"]["promote"]=True;self.write(s)
        self.invoke(success=False)
        s=self.read();prior=s["trace"].count("abandon green");s["blue"]["running"]=True;s["expired"]=True;self.write(s)
        self.invoke(success=False);self.assertEqual(prior,self.read()["trace"].count("abandon green"))

    def test_replaced_container_is_not_stopped_or_promoted(self):
        s=self.read();s["fail"]["promote"]=True;self.write(s);self.invoke(success=False)
        s=self.read();s["green"]["starts"]=99;s["fail"].pop("promote");self.write(s)
        report=self.invoke(success=False)
        self.assertIn("identity changed",report);self.assertEqual(s["trace"].count("promote green"),self.read()["trace"].count("promote green"))

    def test_fenced_source_is_reported_and_never_touched(self):
        s=self.read();s["blue"]["phase"]="fenced";self.write(s)
        report=self.invoke(success=False)
        self.assertIn("fenced",report)
        for op in ("begin blue","start green","cancel blue","stop blue","abandon green"):
            self.assertNotIn(op,self.read()["trace"])

    def test_fenced_old_instance_is_not_rerouted_on_ambiguous_switch(self):
        s=self.read();s["fail"].update(public_health="green",fence_on_failed_cut=True);self.write(s)
        report=self.invoke(success=False)
        self.assertIn("fenced",report)
        s=self.read();self.assertEqual("green",s["route"]);self.assertTrue(s["green"]["running"])
        for op in ("route blue","cancel blue","stop green","abandon green"):
            self.assertNotIn(op,s["trace"])
        self.assertTrue((self.bg/"handoff.pending").is_file())

    def test_fenced_receiver_does_not_replace_source(self):
        s=self.read();s["fail"]["phase"]="fenced";self.write(s)
        report=self.invoke(success=False)
        self.assertIn("fenced",report)
        self.ordered(["begin blue","start green","cancel blue","stop green"])
        for op in ("route green","stop blue","abandon green","promote green"):
            self.assertNotIn(op,self.read()["trace"])

    def test_unjournaled_live_target_and_handoff_are_not_adopted(self):
        s=self.read();s["green"]["running"]=True;self.write(s)
        self.invoke(success=False)
        s=self.read();self.assertNotIn("stop green",s["trace"]);s["green"]["running"]=False;s["blue"]["phase"]="handoff";self.write(s)
        self.invoke(success=False);self.assertNotIn("cancel blue",self.read()["trace"])


if __name__ == "__main__":
    unittest.main()
