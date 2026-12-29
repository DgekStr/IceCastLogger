# -*- coding: utf-8 -*-
"""Screenshot generator for IceCastLogger (runs on the Linux proxy server with Playwright)."""
import asyncio
import os
from playwright.async_api import async_playwright

BASE = "http://192.168.0.150:8190"
OUT = "/tmp/icecast-shots"
LOGIN = os.environ.get("STATS_LOGIN", "admin")
PASS = os.environ.get("STATS_PASS", "")


async def main():
    os.makedirs(OUT, exist_ok=True)
    async with async_playwright() as p:
        browser = await p.chromium.launch(args=["--no-sandbox", "--disable-gpu"])
        ctx = await browser.new_context(viewport={"width": 1500, "height": 950}, device_scale_factor=1,
                                        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
        page = await ctx.new_page()
        await page.goto(BASE + "/", wait_until="domcontentloaded")
        status = await page.evaluate(
            """async (creds) => {
                const r = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(creds)});
                return r.status;
            }""", {"login": LOGIN, "password": PASS})
        print("login status:", status)
        await page.reload(wait_until="domcontentloaded")
        await page.wait_for_selector("#day_table .day-row", timeout=30000)
        await page.wait_for_timeout(1200)
        await page.screenshot(path=os.path.join(OUT, "01-dashboard-dark.png"))
        print("01 done")

        # light theme
        await page.click("#themeBtn")
        await page.wait_for_timeout(600)
        await page.screenshot(path=os.path.join(OUT, "02-dashboard-light.png"))
        print("02 done")
        await page.click("#themeBtn")
        await page.wait_for_timeout(400)

        # live: "Слушают сейчас" detail
        await page.click("#now_bar")
        await page.wait_for_selector("#now_table table", timeout=15000)
        await page.wait_for_timeout(1200)
        await page.screenshot(path=os.path.join(OUT, "10-now-listening.png"))
        print("10 done")
        await page.click("#tabs button[data-tab='day']")
        await page.wait_for_selector("#day_table .day-row", timeout=15000)
        await page.wait_for_timeout(800)

        # day detail: click latest day (first row = newest because default sort by day desc)
        await page.click("#day_table .day-row")
        await page.wait_for_selector(".detail-row .detail-sum", timeout=20000)
        await page.wait_for_timeout(800)
        await page.evaluate("document.querySelector('.detail-row').scrollIntoView({block:'center'})")
        await page.wait_for_timeout(500)
        await page.screenshot(path=os.path.join(OUT, "03-day-detail.png"))
        print("03 done")

        # IP tab with column filter (city = Oryol)
        await page.click("#tabs button[data-tab='ip']")
        await page.wait_for_selector("#ip_table .colfilter-row", timeout=15000)
        await page.evaluate("(() => { IP_FILTERS.city='Oryol'; loadIpTable(); })()")
        await page.wait_for_timeout(1200)
        await page.screenshot(path=os.path.join(OUT, "04-ip-column-filters.png"))
        print("04 done")
        await page.evaluate("resetIpColumnFilters()")
        await page.wait_for_timeout(800)

        # IP x days tab
        await page.click("#tabs button[data-tab='ipday']")
        await page.wait_for_selector("#ipday_table tbody tr", timeout=15000)
        await page.wait_for_timeout(900)
        await page.screenshot(path=os.path.join(OUT, "05-ip-by-days.png"))
        print("05 done")

        # settings (full page)
        await page.click("#tabs button[data-tab='settings']")
        await page.wait_for_selector(".settings-card", timeout=15000)
        await page.wait_for_selector("#mounts_box input[type=checkbox]", timeout=15000)
        await page.wait_for_timeout(1200)
        h = await page.evaluate("document.documentElement.scrollHeight")
        await page.set_viewport_size({"width": 1500, "height": min(h + 40, 5000)})
        await page.wait_for_timeout(600)
        await page.screenshot(path=os.path.join(OUT, "06-settings.png"))
        print("06 done, height", h)
        await page.click("#themeBtn")
        await page.wait_for_timeout(600)
        await page.screenshot(path=os.path.join(OUT, "07-settings-light.png"))
        print("07 done")
        await page.click("#themeBtn")
        await page.set_viewport_size({"width": 1500, "height": 950})

        # mounts
        await page.click("#tabs button[data-tab='mount']")
        await page.wait_for_selector("#mount_table tbody tr", timeout=15000)
        await page.wait_for_timeout(700)
        await page.screenshot(path=os.path.join(OUT, "08-mounts.png"))
        print("08 done")

        # geo
        await page.click("#tabs button[data-tab='geo']")
        await page.wait_for_selector("#geo_table tbody tr", timeout=15000)
        await page.wait_for_timeout(700)
        await page.screenshot(path=os.path.join(OUT, "09-geo.png"))
        print("09 done")

        await browser.close()
    print("ALL DONE")


if __name__ == "__main__":
    asyncio.run(main())
