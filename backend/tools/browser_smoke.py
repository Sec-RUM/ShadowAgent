"""Verify the isolated release_smoke.py stack through an actual browser."""

import argparse
import json
import re
from uuid import uuid4

from playwright.sync_api import Page, expect, sync_playwright

from release_smoke import ACCOUNT, BACKEND, CONSOLE, MODEL, request, require


def check_width(page: Page) -> None:
    require(
        page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"),
        "The page overflows the viewport horizontally",
    )


def verify_keys(page: Page, name: str, original: dict) -> None:
    """Rotate only the temporary key issued by this run, and clean it up."""
    page.get_by_role("navigation", name="应用导航").get_by_role("button", name="密钥中心").click()
    manage = page.get_by_role("button", name="管理 " + name, exact=True)
    manage.click()
    with page.expect_response(lambda res: res.url.endswith("/rotate") and res.request.method == "POST") as rotation:
        page.get_by_role("button", name="确认轮换密钥").click()
    replacement = rotation.value.json()
    require(replacement["item"]["expires_at"] == original["item"]["expires_at"], "Expiry changed")
    expect(page.get_by_role("dialog", name="密钥已签发")).to_be_visible()
    page.get_by_role("button", name="完成", exact=True).click()
    require(page.locator("body").inner_text().find(replacement["api_key"]) == -1, "Key not cleared")
    row = page.locator(".key-row").filter(has_text=name)
    expect(row).to_contain_text(replacement["item"]["key_prefix"])
    for action, state in (("停用密钥", "已停用"), ("恢复密钥", "生效中"), ("删除密钥", "")):
        manage.click()
        page.get_by_role("button", name=action, exact=True).click()
        page.get_by_role("button", name="确认" + action, exact=True).click()
        if state:
            expect(row).to_contain_text(state)
        else:
            expect(row).to_have_count(0)
    print("PASS rotation, expiry preservation, revocation, reactivation and deletion")


def verify_editors(page: Page) -> None:
    nav = page.get_by_role("navigation", name="应用导航")
    nav.get_by_role("button", name="策略配置").click()
    expect(page.get_by_text("平台共享 · 只读", exact=True).first).to_be_visible()
    name = "Browser policy " + uuid4().hex[:8]
    page.get_by_role("button", name="新增审计策略").click()
    page.get_by_label("策略名称").fill(name)
    page.get_by_label("匹配表达式").fill("browser-demo-marker")
    page.get_by_role("button", name="保存策略").click()
    page.get_by_role("button", name="编辑 " + name).click()
    page.get_by_role("button", name="启用策略").click()
    page.get_by_role("button", name="保存策略").click()
    expect(page.locator(".policy-row").filter(has_text=name)).to_contain_text("已停用")
    page.get_by_role("button", name="删除 " + name).click()
    page.get_by_role("button", name="确认删除审计策略").click()
    expect(page.get_by_text(name, exact=True)).to_have_count(0)

    nav.get_by_role("button", name="自定义规则").click()
    name = "Browser rule " + uuid4().hex[:8]
    page.get_by_role("button", name="新建规则").click()
    page.get_by_label("规则名称").fill(name)
    page.get_by_label("匹配内容").fill("草稿")
    page.get_by_label("样本文本").fill("草稿 A，草稿 B")
    page.get_by_role("button", name="测试匹配").click()
    expect(page.get_by_text("命中 2 处", exact=True)).to_be_visible()
    page.get_by_role("button", name="保存规则").click()
    expect(page.get_by_role("heading", name=name + " 关键词", exact=True)).to_be_visible()
    with page.expect_download() as download:
        page.get_by_role("button", name=re.compile(r"导出 [1-9]")).click()
    exported = json.loads(download.value.path().read_bytes())
    require(any(rule["name"] == name for rule in exported["exported_rules"]), "Rule missing")
    page.get_by_role("button", name="删除 " + name).click()
    page.get_by_role("button", name="确认删除规则").click()
    expect(page.locator(".rule-row").filter(has_text=name)).to_have_count(0)
    page.locator('input[type="file"]').set_input_files(download.value.path())
    expect(page.get_by_role("dialog", name="合并规则")).to_contain_text(name)
    page.get_by_role("button", name="确认导入").click()
    expect(page.locator(".rule-row").filter(has_text=name)).to_be_visible()
    page.get_by_role("button", name="删除 " + name).click()
    page.get_by_role("button", name="确认删除规则").click()
    expect(page.locator(".rule-row").filter(has_text=name)).to_have_count(0)
    print("PASS shared policy scope, create, edit, dry-run, export, import and delete")


def verify_orgs(page: Page) -> None:
    nav = page.get_by_role("navigation", name="应用导航")
    nav.get_by_role("button", name="组织管理").click()
    name = "Browser team " + uuid4().hex[:8]
    page.get_by_role("button", name="创建组织").click()
    page.get_by_label("组织名称").fill(name)
    page.get_by_label("组织标识").fill("team-" + uuid4().hex[:8])
    page.get_by_role("button", name="确认创建组织").click()
    expect(page.get_by_role("heading", name=name, exact=True)).to_be_visible()
    expect(page.get_by_text(ACCOUNT["email"], exact=True)).to_be_visible()
    page.get_by_role("button", name="单点登录", exact=True).click()
    page.get_by_role("button", name="配置单点登录").click()
    page.get_by_label("提供商名称").fill("Local fixture")
    page.get_by_label("签发地址").fill("https://identity.example.invalid")
    page.get_by_label("Client ID").fill("browser-demo")
    page.get_by_label("Client Secret").fill(uuid4().hex)
    page.get_by_role("button", name="启用单点登录").click()
    page.get_by_role("button", name="保存更改").click()
    expect(page.get_by_text("Local fixture · 未启用")).to_be_visible()
    page.get_by_role("button", name="移除配置").click()
    page.get_by_role("button", name="确认移除").click()
    expect(page.get_by_role("button", name="配置单点登录")).to_be_visible()
    nav.get_by_role("button", name="密钥中心").click()
    expect(page.get_by_text("还没有密钥", exact=False)).to_be_visible()
    page.get_by_label("切换当前组织").select_option(index=0)
    expect(page.get_by_text("release-smoke", exact=True).first).to_be_visible()
    print("PASS organization switch, membership, SSO configuration and scoped keys")


def verify(channel: str | None) -> None:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, color_scheme="light")
        page.set_default_timeout(10_000)
        errors: list[str] = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.goto(CONSOLE)
        page.get_by_label("邮箱", exact=True).fill(ACCOUNT["email"])
        page.get_by_label("密码", exact=True).fill(ACCOUNT["password"])
        page.get_by_role("button", name="进入控制台", exact=True).click()

        navigation = page.get_by_role("navigation", name="应用导航")
        expect(page.get_by_role("heading", name="安全总览", exact=True)).to_be_visible()
        stats = page.get_by_role("region", name="事件统计")
        blocked = stats.get_by_role("button", name=re.compile(r"已阻断\s*[1-9]"))
        expect(blocked).to_be_enabled()
        check_width(page)
        blocked.click()
        record = page.get_by_text("What is the service status?", exact=False).first
        expect(record).to_be_visible()
        record.click()
        detail = page.get_by_role("dialog", name="日志详情")
        expect(detail).to_be_visible()
        page.keyboard.press("Escape")
        expect(detail).to_have_count(0)
        page.get_by_role("button", name="取消限定").click()
        page.get_by_role("button", name="刷新", exact=True).click()
        expect(record).to_be_visible()

        page.keyboard.press("Control+k")
        lookup = page.get_by_role("combobox", name="搜索页面")
        lookup.fill("keys")
        lookup.press("Enter")
        page.get_by_role("button", name="签发新密钥").click()
        key_name = f"Browser test key {uuid4().hex[:8]}"
        page.get_by_label("密钥名称").fill(key_name)
        with page.expect_response(
            lambda response: response.url == f"{BACKEND}/api/v1/api-keys" and response.request.method == "POST"
        ) as issue:
            page.get_by_role("button", name="签发并显示明文").click()
        client = {"Authorization": f"Bearer {issue.value.json()['api_key']}"}
        expect(page.get_by_role("dialog", name="密钥已签发")).to_be_visible()
        page.get_by_role("button", name="清除最新明文密钥展示").click()
        expect(page.get_by_text(key_name, exact=True)).to_be_visible()
        expect(page.get_by_role("button", name="复制明文密钥")).to_have_count(0)
        print("PASS login, overview drill-down, audit dialog, quick navigation and key issuance")

        navigation.get_by_role("button", name="模型对话").click()
        expect(page.get_by_text(MODEL, exact=True).first).to_be_visible()
        field = page.get_by_label("输入消息", exact=True)
        field.fill("What is the current status?")
        page.get_by_role("button", name="发送", exact=True).click()
        replies = page.get_by_text("Status: ready", exact=True)
        expect(replies).to_have_count(1)
        page.get_by_role("button", name="流式回复", exact=True).click()
        field.fill("Please confirm again.")
        field.press("Enter")
        expect(replies).to_have_count(2)
        page.get_by_role("button", name="新建对话").click()
        expect(replies).to_have_count(0)
        print("PASS model discovery, JSON and streaming chat, conversation reset")

        url = f"{BACKEND}/api/v1/tools/authorize"
        operation = {"tool_name": "read_summary", "parameters": {"chapter": 3}}
        pending = json.loads(request(url, operation, headers=client, status=202))
        approval_id = pending["approval_id"]
        navigation.get_by_role("button", name="审批中心").click()
        page.get_by_text(approval_id, exact=True).click()
        dialog = page.get_by_role("dialog", name="审批详情")
        dialog.get_by_label("审批意见").fill("Verified read-only fixture.")
        dialog.get_by_role("button", name="审批通过").click()
        dialog.get_by_role("button", name="确认通过").click()
        expect(dialog).to_have_count(0)
        operation["approval_id"] = approval_id
        require(json.loads(request(url, operation, headers=client))["authorized"] is True, "No grant")
        request(url, operation, headers=client, status=409)
        page.get_by_role("button", name="全部记录", exact=True).click()
        row = page.get_by_role("button").filter(has_text=approval_id)
        expect(row).to_contain_text("授权已使用")
        print("PASS review in browser, single-use redemption and audit history")

        verify_keys(page, key_name, issue.value.json())
        verify_editors(page)
        verify_orgs(page)
        page.get_by_role("button", name="切换深色主题").click()
        expect(page.locator("html")).to_have_attribute("data-theme", "dark")
        page.emulate_media(reduced_motion="reduce")
        page.set_viewport_size({"width": 390, "height": 844})
        menu = page.get_by_role("button", name="打开导航")
        menu.click()
        drawer = page.get_by_role("dialog", name="移动导航")
        drawer.get_by_role("button", name="模型对话").click()
        expect(drawer).to_have_count(0)
        expect(page.get_by_role("button", name="发送", exact=True)).to_be_in_viewport()
        check_width(page)
        menu.click()
        drawer.get_by_role("button", name="退出登录").click()

        privileged: list[str] = []
        page.on("request", lambda req: privileged.append(req.url) if req.url.startswith(f"{BACKEND}/api/v1/")
                and "/auth/bootstrap-status" not in req.url else None)
        page.get_by_role("button", name="使用本地验证数据进入").click()
        expect(page.get_by_text("本地演示数据", exact=True)).to_be_visible()
        stats.get_by_role("button", name=re.compile(r"已阻断\s*[1-9]")).click()
        expect(page.get_by_role("button", name="取消限定")).to_be_visible()
        menu.click()
        expect(drawer.get_by_role("button", name="密钥中心")).to_have_count(0)
        page.keyboard.press("Escape")
        expect(drawer).to_have_count(0)
        check_width(page)
        require(not privileged, "Preview contacted a privileged API")
        require(not errors, f"Uncaught browser errors: {errors[:2]}")
        print("PASS dark theme, mobile layout, logout and isolated preview")
        browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", help="Installed Chromium channel, e.g. msedge")
    verify(parser.parse_args().channel)
