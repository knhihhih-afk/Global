# -*- coding: utf-8 -*-
"""شكل رسائل تيليجرام: بطاقات هادية بخطوط وأيقونات (HTML)"""
import html
import logging
import os
import re

BOT_NAME = os.environ.get("BOT_NAME", "Music Bot")
log = logging.getLogger("ui")


def esc(x):
    return html.escape(str(x), quote=False)


_LEAD = re.compile(r"^[^\w\u0600-\u06FF/]+")


def clean(text):
    """يشيل الإيموجي والرموز من أول نص الخطأ"""
    return _LEAD.sub("", str(text)).strip()


def card(icon, title, line=None, rows=(), note=None):
    """line: HTML جاهز (استخدم esc لأي نص من المستخدم)، rows: [(إيموجي, عنوان, قيمة)]"""
    out = [f"╭─ {icon} <b>{esc(title)}</b>"]
    if line:
        for ln in str(line).split("\n"):
            out.append(f"│ {ln}")
    if rows:
        out.append("│")
        for emo, label, val in rows:
            out.append(f"│ {emo} {esc(label)} ‹<code>{esc(val)}</code>›")
    out.append(f"╰─ <i>{esc(note)}</i>" if note else "╰─")
    return "\n".join(out)


def working(what, detail=None):
    rows = [("🎯", "الهدف", detail)] if detail else ()
    return card("⏳", "لحظة", esc(what) + " ...", rows)


def ok(title, line, rows=(), note=None):
    return card("✅", title, esc(line), rows, note)


def err(line, hint=None):
    return card("⚠️", "تنبيه", "🔸 " + esc(line), (), hint)


def usage(cmd, args, example):
    return card("📖", "طريقة الاستخدام", f"<code>{esc(cmd)} {esc(args)}</code>", [("💡", "مثال", example)])


def stopped(line):
    return card("⏹", "تم الإيقاف", esc(line))


def menu():
    return (
        f"╭─ 🎧 <b>{esc(BOT_NAME)}</b>\n"
        "│ موسيقى لفري فاير\n"
        "│\n"
        "├ 🎶 <b>الموسيقى</b>\n"
        "│   /play ‹كود_الفريق›  ← يشغل s.mp3\n"
        "│   /resume  ·  /stop\n"
        "╰─ <i>داخل اللعبة اكتب !help في شات الفريق</i>"
    )


async def reply(message, text):
    return await message.reply_text(text, parse_mode="HTML", disable_web_page_preview=True)


async def edit(msg, text):
    try:
        return await msg.edit_text(text, parse_mode="HTML", disable_web_page_preview=True)
    except Exception as e:                       # مثل: الرسالة ما تغيرت
        log.debug("edit skipped: %s", e)
        return None
