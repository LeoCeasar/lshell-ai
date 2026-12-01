"""Exercise installed console assets and management workflows in Chromium over real TLS."""

import argparse
import hashlib
import hmac
import json
import re
import secrets
import ssl
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from playwright.sync_api import expect, sync_playwright

from run_tls_ingress import BOOTSTRAP, INGRESS, _docker, _key, _pem, _pki


SERVER = "lshell-dss-t08-server:local"
PASSWORD = "fixture password initial"
SEED = b"test-setup-seed-2026"
BOOTSTRAP_WEB = BOOTSTRAP.replace("    admin = center.administrators.sign_in", f"""    from dss_server.audit.records import record
    from time import time
    center.administrators.configure_totp(db, 'tester', {PASSWORD!r}, {SEED!r})
    record(db, int(time()), 'fixture_note', 'center', details={{'text': '<strong>已授权</strong>'}})
    admin = center.administrators.sign_in""")


class Otp:
    last = -1

    def next(self):
        counter = int(time()) // 30
        if counter <= self.last:
            sleep(max(0, (self.last + 1) * 30 - time()) + .15)
            counter = int(time()) // 30
        self.last = counter
        digest = hmac.digest(SEED, counter.to_bytes(8, "big"), hashlib.sha1)
        offset = digest[-1] & 15
        return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1_000_000:06d}"


def transport(url, tls, method, path, payload=None, headers=None):
    request = Request(url + path, data=json.dumps(payload).encode() if payload is not None else None,
                      method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urlopen(request, context=tls, timeout=5) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def populate(url, tls, directory, bootstrap):
    def api(method, path, payload=None, headers=None, *, status=200, tls=tls):
        actual, body = transport(url, tls, method, "/api/v1" + path, payload, headers)
        assert actual == status, (method, path, actual, status)
        return json.loads(body)

    key = Ed25519PrivateKey.generate()
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture")]))
           .sign(key, None))
    enrolled = api("POST", "/clients/register", {"csr": _pem(csr).decode()},
                   {"Authorization": "Enrollment " + bootstrap["enrollment"]}, status=201)
    cert, secret = directory / "machine.pem", directory / "machine.key"
    cert.write_text(enrolled["certificate"], encoding="ascii")
    secret.write_bytes(_key(key))
    machine_tls = ssl.create_default_context(cadata=bootstrap["server_ca"])
    machine_tls.load_cert_chain(cert, secret)
    admin = {"Authorization": "Bearer " + bootstrap["admin"]}
    edited = {"machine_id": "live-fixture", "expected_binding_generation": 1, "expected_version": 1,
              "policy": {"version": 2, "default_action": "deny", "permissions": {
                  "docker.restart": {"decision": "approval", "constraints": {"containers": ["fixture"]}},
              }}}
    preview = api("PUT", "/policies", edited, admin, status=409)
    lease = api("PUT", "/policies", {**edited, "confirmation_digest": preview["details"]["confirmation_digest"]}, admin)["document"]
    api("POST", "/clients/heartbeat", {"kind": "heartbeat", "binding_generation": 1, "applied_version": 2,
        "application_state": "applied", "policy_digest": lease["policy_digest"], "lease_expires_at": lease["expires_at"],
        "ack_sequence": 1}, tls=machine_tls)
    for name in ("approve-fixture", "code-fixture", "reject-fixture", "revoke-fixture", "delayed-fixture"):
        api("POST", "/requests", {"request_id": name, "requester_uid": 1024, "operation": "docker.restart",
            "parameters": {"container": "fixture"}, "resource_id": "a" * 64, "policy_version": 2}, tls=machine_tls, status=201)


def browser(url, chrome, screenshots):
    factors = Otp()
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(executable_path=chrome, headless=True)
        # Python also verifies the test CA. Chromium uses an isolated certificate exception for this test origin.
        context = instance.new_context(ignore_https_errors=True, viewport={"width": 1250, "height": 850})
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(url)
        page.get_by_label("管理员账号").fill("tester")
        page.get_by_label("密码", exact=True).fill(PASSWORD)
        page.get_by_label("验证器动态码").fill(factors.next())
        page.get_by_role("button", name="登录", exact=True).click()
        expect(page.get_by_text("live-fixture", exact=True)).to_be_visible()
        cookie = next(cookie for cookie in context.cookies() if cookie["name"] == "__Host-dss-session")
        assert cookie["httpOnly"] and cookie["secure"] and cookie["sameSite"] == "Strict"
        if screenshots:
            page.screenshot(path=str(screenshots / "machines.png"))

        def details(name):
            page.get_by_role("row").filter(has_text=name).get_by_role("button", name="查看详情").click()
            expect(page.get_by_role("heading", name="审批详情")).to_be_visible()

        def approval(name, action, *, factor=False):
            details(name)
            page.get_by_role("button", name=action, exact=True).click()
            page.get_by_role("checkbox", name="我已核对该申请和目标资源。").check()
            if factor:
                page.get_by_role("dialog").get_by_label("验证器动态码").fill(factors.next())
            page.get_by_role("button", name="确认" + action).click()

        page.get_by_role("button", name="待审批").click()
        approval("approve-fixture", "直接授权执行", factor=True)
        expect(page.get_by_role("status").filter(has_text="approve-fixture · 已批准")).to_be_visible()
        approval("code-fixture", "生成一次性密码", factor=True)
        issued = page.locator('dialog output')
        expect(issued).to_have_text(re.compile(r"^[0-9]{8}$"))
        code = issued.inner_text()
        page.get_by_role("button", name="关闭", exact=True).click()
        expect(page.get_by_text(code, exact=True)).to_have_count(0)
        details("code-fixture")
        expect(page.get_by_text("尚无有效授权")).to_have_count(0)
        page.get_by_role("button", name="关闭", exact=True).click()
        approval("reject-fixture", "拒绝操作")
        expect(page.get_by_role("status").filter(has_text="reject-fixture · 已拒绝")).to_be_visible()
        approval("revoke-fixture", "撤销授权")
        expect(page.get_by_role("status").filter(has_text="revoke-fixture · 已撤销")).to_be_visible()

        page.evaluate("""() => {
          const send = window.fetch.bind(window);
          window.fetch = async (...args) => {
            if (args[0] !== '/management/requests/delayed-fixture/generate-code') return send(...args);
            await new Promise(resolve => { window.releaseFixtureReply = resolve; });
            return new Response(JSON.stringify({code:'10020304',expires_at:Math.floor(Date.now()/1000)+60}));
          };
        }""")
        details("delayed-fixture")
        page.get_by_role("button", name="生成一次性密码", exact=True).click()
        page.get_by_role("checkbox", name="我已核对该申请和目标资源。").check()
        page.get_by_role("dialog").get_by_label("验证器动态码").fill("123456")
        page.get_by_role("button", name="确认生成一次性密码").click()
        page.wait_for_function("typeof window.releaseFixtureReply === 'function'")
        page.get_by_role("button", name="关闭", exact=True).click()
        details("code-fixture")
        page.evaluate("window.releaseFixtureReply()")
        expect(page.get_by_role("heading", name="审批详情")).to_be_visible()
        expect(page.get_by_text("10020304", exact=True)).to_have_count(0)
        page.get_by_role("button", name="关闭", exact=True).click()

        page.get_by_role("button", name="权限策略", exact=True).click()
        search = page.get_by_label("搜索能力")
        search.fill("shell.root")
        expect(page.get_by_role("row").filter(has_text="shell.root").get_by_role("button", name="编辑")).to_be_disabled()
        search.fill("docker.restart")
        page.get_by_role("row").filter(has_text="docker.restart").get_by_role("button", name="编辑").click()
        page.get_by_label("决策", exact=True).select_option("deny")
        page.get_by_role("button", name="保存到待发布草稿").click()
        page.get_by_role("button", name="验证并预览", exact=True).click()
        expect(page.get_by_role("heading", name="验证及差异预览")).to_be_visible()
        page.get_by_role("checkbox", name="我已核对候选规则、受影响的服务器及版本。").check()
        page.get_by_role("button", name="确认发布").click()
        expect(page.get_by_role("heading", name="live-fixture · v3")).to_be_visible()
        if screenshots:
            page.screenshot(path=str(screenshots / "policy.png"))

        def publish_preview():
            expect(page.get_by_role("heading", name="验证及差异预览")).to_be_visible()
            page.get_by_role("checkbox", name="我已核对候选规则、受影响的服务器及版本。").check()
            page.get_by_role("button", name="确认发布").click()

        page.get_by_role("button", name="新建分组", exact=True).click()
        page.get_by_label("分组名称").fill("qa-linux")
        page.get_by_role("dialog").get_by_role("button", name="验证并预览", exact=True).click()
        publish_preview()
        expect(page.get_by_role("heading", name="qa-linux · v1")).to_be_visible()
        page.get_by_label("配置范围").select_option("machine")
        page.get_by_label("所属分组").select_option("qa-linux")
        page.get_by_role("button", name="验证并预览", exact=True).click()
        publish_preview()
        expect(page.get_by_role("heading", name="live-fixture · v4")).to_be_visible()
        page.get_by_label("配置范围").select_option("group")
        page.get_by_role("button", name="恢复产品默认", exact=True).click()
        publish_preview()
        expect(page.get_by_role("heading", name="qa-linux · v2")).to_be_visible()
        page.get_by_label("回滚目标版本").select_option("1")
        page.get_by_role("button", name="预览回滚", exact=True).click()
        publish_preview()
        expect(page.get_by_role("heading", name="qa-linux · v3")).to_be_visible()

        page.get_by_role("button", name="审核日志", exact=True).click()
        expect(page.get_by_text("console_policy_edit", exact=True).first).to_be_visible()
        page.get_by_role("row").filter(has_text="fixture_note").get_by_role("button", name="事件详情").click()
        expect(page.get_by_role("dialog").get_by_text("<strong>已授权</strong>")).to_be_visible()
        expect(page.get_by_role("dialog").locator("strong")).to_have_count(0)
        page.get_by_role("button", name="关闭", exact=True).click()
        expect(page.get_by_text(code, exact=True)).to_have_count(0)
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.get_by_role("button", name="退出", exact=True).click()
        expect(page.get_by_role("heading", name="登录管理控制台")).to_be_visible()
        assert not errors, errors
        instance.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chrome", help="Chromium or Chrome executable; defaults to Playwright's Chromium")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    prefix = "dss-web-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + prefix
    server, ingress = prefix + "-server", prefix + "-ingress"
    volumes = {}
    try:
        for name, destination in {"state": "/var/lib/dss-center", "pki": "/etc/dss-center/pki",
                                  "socket": "/run/dss-center", "ingress": "/etc/dss-ingress"}.items():
            volume = f"{prefix}-{name}"
            _docker("volume", "create", "--label", label, volume)
            volumes[name] = ["--mount", f"type=volume,source={volume},target={destination}"]
        materials, root = _pki(browser=True)
        bootstrap = _docker("run", "--rm", "-i", "--network", "none", "--label", label, "--user", "0",
                            *(entry for mount in volumes.values() for entry in mount), "--entrypoint", "python", SERVER,
                            "-c", BOOTSTRAP_WEB, value=json.dumps(materials))
        session = {**json.loads(bootstrap.stdout), "server_ca": root}
        _docker("run", "-d", "--publish", "127.0.0.1::8443", "--label", label, "--name", ingress,
                *volumes["socket"], *volumes["ingress"], "--entrypoint", "nginx", INGRESS,
                "-c", "/etc/dss-ingress/nginx.conf", "-g", "daemon off;")
        port = _docker("port", ingress, "8443/tcp").stdout.strip().rsplit(":", 1)[1]
        origin = f"https://localhost:{port}"
        _docker("run", "-d", "--network", "none", "--label", label, "--name", server,
                *volumes["state"], *volumes["pki"], *volumes["socket"], SERVER, "serve", "--web-origin", origin)
        tls = ssl.create_default_context(cadata=root)
        deadline = monotonic() + 15
        while monotonic() < deadline:
            try:
                if transport(origin, tls, "GET", "/")[0] == 200:
                    break
            except URLError:
                pass
            sleep(.15)
        else:
            raise RuntimeError("fixture HTTPS console did not become ready")
        with TemporaryDirectory(prefix="dss-web-credentials-") as temporary:
            populate(origin, tls, Path(temporary), session)
            browser(origin, args.chrome, args.screenshots)
        print("Packaged HTTPS console passed browser session, approvals, sensitive response isolation, policy and audit checks")
    finally:
        containers = _docker("ps", "--all", "--quiet", "--filter", "label=" + label, check=False).stdout.split()
        if containers:
            _docker("rm", "-f", *containers, check=False)
        for name in volumes:
            volume = f"{prefix}-{name}"
            inspect = _docker("volume", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', volume, check=False)
            if inspect.returncode == 0 and inspect.stdout.strip() == prefix:
                _docker("volume", "rm", volume, check=False)


if __name__ == "__main__":
    main()
