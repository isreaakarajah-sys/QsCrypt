#!/usr/bin/env python3
"""Draws the installer's fixed texts as outlines in the app's Hacen fonts.

The fonts are sealed with the activation code, and the installer's first
screens come before the code. So, like the app's activation screen
(android/tools/text_art.py), those texts ship as shapes, never as a font
file. Once the code is typed, the installer opens the real fonts in memory.

    setup_art.py --fonts DIR    # DIR holds hacen_xxl.ttf, hacen_xl.ttf, hacen_print.ttf

Writes ui/art.css (masks tinted with currentColor, sized in CSS pixels) and
ui/art.js (the same texts, for screen readers). Arabic with Latin words or
digits is laid out right to left, each run shaped in its own direction.
Needs libharfbuzz (system) and fontTools.
"""
import argparse
import ctypes
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', '..', 'android', 'tools'))
from text_art import Face, Info, Pos, hb  # noqa: E402  (shaping set up there)
from fontTools.pens.svgPathPen import SVGPathPen  # noqa: E402
from fontTools.pens.transformPen import TransformPen  # noqa: E402

UI = os.path.join(HERE, '..', 'ui')
UNITS = 10  # viewBox units per CSS pixel

hb.hb_buffer_set_direction.argtypes = [ctypes.c_void_p, ctypes.c_int]
LTR_DIR, RTL_DIR = 4, 5

# name, font, size px, line height px (None: one line), align, lines
ART = [
    # frame and side panel
    ('tb_install', 'print', 12.5, None, 'start', ['تثبيت البرنامج']),
    ('tb_uninstall', 'print', 12.5, None, 'start', ['إزالة البرنامج']),
    ('tagline', 'print', 13, None, 'center', ['صَوْنُ الأماناتِ وتحصينُ الأسرار']),
    ('st_welcome', 'xl', 14, None, 'start', ['الترحيب']),
    ('st_code', 'xl', 14, None, 'start', ['كلمة التفعيل']),
    ('st_options', 'xl', 14, None, 'start', ['الخيارات']),
    ('st_install', 'xl', 14, None, 'start', ['التثبيت']),
    ('st_ready', 'xl', 14, None, 'start', ['جاهز']),
    ('st_confirm', 'xl', 14, None, 'start', ['التأكيد']),
    ('st_remove', 'xl', 14, None, 'start', ['الإزالة']),
    ('st_removed', 'xl', 14, None, 'start', ['تمّت']),
    ('foot', 'print', 12.5, None, 'start', ['بلا إنترنت، بلا حساب، بلا تتبّع']),
    ('eb1', 'xl', 12.5, None, 'start', ['الخطوة 1 من 4']),
    ('eb2', 'xl', 12.5, None, 'start', ['الخطوة 2 من 4']),
    ('eb3', 'xl', 12.5, None, 'start', ['الخطوة 3 من 4']),
    ('eb4', 'xl', 12.5, None, 'start', ['الخطوة 4 من 4']),
    ('eb_un', 'xl', 12.5, None, 'start', ['إزالة البرنامج']),
    # buttons
    ('b_next', 'xl', 14, None, 'center', ['التالي']),
    ('b_cancel', 'xl', 14, None, 'center', ['إلغاء']),
    ('b_back', 'xl', 14, None, 'center', ['رجوع']),
    ('b_unlock', 'xl', 14, None, 'center', ['فتح ومتابعة']),
    ('b_install', 'xl', 14, None, 'center', ['تثبيت']),
    ('b_retry', 'xl', 14, None, 'center', ['إعادة المحاولة']),
    ('b_finish', 'xl', 14, None, 'center', ['إنهاء']),
    ('b_close', 'xl', 14, None, 'center', ['إغلاق']),
    ('b_remove', 'xl', 14, None, 'center', ['إزالة']),
    ('b_continue', 'xl', 14, None, 'center', ['متابعة']),
    ('b_cancel_install', 'xl', 14, None, 'center', ['إلغاء التثبيت']),
    ('b_stop', 'xl', 14, None, 'center', ['إيقاف']),
    ('b_change', 'xl', 13, None, 'center', ['تغيير...']),
    ('b_installing', 'xl', 14, None, 'center', ['جارٍ التثبيت']),
    ('b_removing', 'xl', 14, None, 'center', ['جارٍ الإزالة']),
    # welcome
    ('w_title', 'xxl', 25, None, 'start', ['أهلاً بك في QsCrypt']),
    ('w_lead', 'print', 14, 24, 'start', ['حاويات وملفات مشفّرة على حاسوبك، بمحرّك تطبيق أندرويد نفسه وبهوية واحدة معه.', 'يكتمل التثبيت في أقل من دقيقة.']),
    ('f1_t', 'xl', 14, None, 'start', ['حاويات VeraCrypt وBitLocker وQsCrypt']),
    ('f1_d', 'print', 13, None, 'start', ['افتحها وأنشئها، أو ركّبها كأقراص في «هذا الكمبيوتر».']),
    ('f2_t', 'xl', 14, None, 'start', ['حاسوبك وجوالك هوية واحدة']),
    ('f2_d', 'print', 13, None, 'start', ['اربطهما وجهاً لوجه برمز QR، من غير أي شبكة.']),
    ('f3_t', 'xl', 14, None, 'start', ['لا يتصل بالإنترنت أبداً']),
    ('f3_d', 'print', 13, None, 'start', ['لا حساب ولا تتبّع، ولا سطر واحد من كود الشبكة.']),
    ('m_version', 'print', 13, None, 'start', ['الإصدار']),
    ('m_size', 'print', 13, None, 'start', ['الحجم']),
    ('m_mb', 'print', 13, None, 'start', ['ميغابايت']),
    ('m_user', 'print', 13, None, 'start', ['لهذا المستخدم، بلا صلاحيات المدير']),
    ('w_update', 'print', 13, 21, 'start', ['هذه النسخة مثبّتة على الجهاز من قبل، وستُحدَّث في مكانها.', 'تبقى إعداداتك وحاوياتك كما هي.']),
    # the activation code
    ('p_title', 'xxl', 25, None, 'start', ['كلمة التفعيل']),
    ('p_lead', 'print', 14, 24, 'start', ['هذا المثبّت مقفل بكلمة التفعيل التي وصلتك مع البرنامج. اكتبها هنا مرة واحدة:', 'بها يُفتح المثبّت ويُفعَّل البرنامج، فلا يطلبها منك بعد ذلك.']),
    ('p_placeholder', 'print', 15, None, 'center', ['كلمة التفعيل']),
    ('s_checking', 'print', 13, None, 'start', ['جارٍ التحقق...']),
    ('s_wrong', 'print', 13, None, 'start', ['كلمة التفعيل غير صحيحة. تأكد منها وحاول مرة أخرى.']),
    ('s_wrong_hint', 'print', 13, 21, 'start', ['كلمة التفعيل غير صحيحة.', 'الأحرف الكبيرة والصغيرة سواء، والشرطات والمسافات لا تهمّ.']),
    ('s_good', 'print', 13, None, 'start', ['كلمة التفعيل صحيحة.']),
    ('s_again', 'print', 13, None, 'start', ['يمكنك المحاولة الآن.']),
    ('s_wait', 'print', 13, None, 'start', ['محاولات خاطئة كثيرة. انتظر']),
    ('s_seconds', 'print', 13, None, 'start', ['ثانية']),
    ('p_note', 'print', 13, 21, 'start', ['البرنامج داخل هذا الملف مشفّر بكلمة التفعيل، فلا يمكن استخراجه ولا تشغيله من دونها.', 'والكلمة لا تُحفظ على الجهاز.']),
    # leaving, and a broken file
    ('d_title', 'xxl', 18, None, 'start', ['إلغاء التثبيت؟']),
    ('d_text', 'print', 13.5, 22, 'start', ['لن يُثبَّت البرنامج على هذا الجهاز.', 'تستطيع تشغيل المثبّت لاحقاً.']),
    ('x_title', 'xxl', 25, None, 'start', ['هذا المثبّت غير مكتمل']),
    ('x_lead', 'print', 14, 24, 'start', ['لم يُعثر على البرنامج داخل هذا الملف، وربما انقطع تنزيله.', 'اطلب نسخة جديدة ممّن أرسله إليك.']),
]

FONT_FILES = {'xxl': 'hacen_xxl.ttf', 'xl': 'hacen_xl.ttf', 'print': 'hacen_print.ttf'}
LATIN = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?')
MAX_WIDTH = 560  # the page's text column, CSS px


def runs(line):
    """Logical runs: ('ltr', 'VeraCrypt') for Latin words and digits, ('rtl', ...) for the rest."""
    out, pos = [], 0
    for m in LATIN.finditer(line):
        if m.start() > pos:
            out.append(('rtl', line[pos:m.start()]))
        out.append(('ltr', m.group()))
        pos = m.end()
    if pos < len(line):
        out.append(('rtl', line[pos:]))
    return out


def shape(face, text, direction):
    """Glyphs in visual order (left to right) with pen positions, in font units."""
    buf = hb.hb_buffer_create()
    raw = text.encode('utf-8')
    hb.hb_buffer_add_utf8(buf, raw, len(raw), 0, -1)
    hb.hb_buffer_guess_segment_properties(buf)
    hb.hb_buffer_set_direction(buf, direction)
    hb.hb_buffer_set_language(buf, hb.hb_language_from_string(b'ar', -1))
    hb.hb_shape(face.font, buf, None, 0)
    n = ctypes.c_uint()
    infos = hb.hb_buffer_get_glyph_infos(buf, ctypes.byref(n))
    pos = hb.hb_buffer_get_glyph_positions(buf, ctypes.byref(n))
    out, x = [], 0
    for i in range(n.value):
        gid = infos[i].codepoint
        if gid == 0:
            raise SystemExit(f'missing glyph in {text!r}')
        out.append((face.order[gid], x + pos[i].x_offset, pos[i].y_offset))
        x += pos[i].x_advance
    hb.hb_buffer_destroy(buf)
    return out, x


def line_glyphs(face, line):
    """A right-to-left line: its runs in visual order, left to right."""
    parts = [shape(face, t, LTR_DIR if k == 'ltr' else RTL_DIR) for k, t in runs(line)]
    glyphs, x = [], 0
    for g, w in reversed(parts):
        glyphs.extend((name, x + gx, gy) for name, gx, gy in g)
        x += w
    return glyphs, x


def build(face, size, line_height, align, lines):
    s = size / face.upem
    box = (face.ascent + face.descent) * s
    lh = line_height or box
    shaped = [line_glyphs(face, t) for t in lines]
    width = max(w for _, w in shaped) * s
    height = lh * (len(lines) - 1) + box
    cmds = []
    for i, (glyphs, w) in enumerate(shaped):
        x0 = {'center': (width - w * s) / 2, 'start': width - w * s, 'end': 0}[align]
        baseline = i * lh + face.ascent * s
        for name, gx, gy in glyphs:
            pen = SVGPathPen(face.glyphs, ntos=lambda v: str(round(v)))
            k = s * UNITS
            face.glyphs[name].draw(TransformPen(pen, (k, 0, 0, -k, (x0 + gx * s) * UNITS, (baseline - gy * s) * UNITS)))
            c = pen.getCommands()
            if c:
                cmds.append(c)
    return ' '.join(cmds), width, height


def data_uri(d, w, h):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w * UNITS} {h * UNITS}"><path d="{d}" fill="#000"/></svg>'
    return 'data:image/svg+xml,' + svg.replace('%', '%25').replace('<', '%3C').replace('>', '%3E').replace('#', '%23').replace('"', '%22')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--fonts', required=True)
    a = ap.parse_args()
    faces = {k: Face(os.path.join(a.fonts, f)) for k, f in FONT_FILES.items()}
    css = ['/* Made by desktop/setup/tools/setup_art.py: the installer\'s fixed texts as outlines of the',
           '   app\'s Hacen fonts (sealed until the code is typed). Do not edit; run the tool again. */',
           '.art{display:inline-block;flex:none;vertical-align:middle;background:currentColor;'
           '-webkit-mask:var(--i) center/100% 100% no-repeat;mask:var(--i) center/100% 100% no-repeat}']
    texts = {}
    for name, font, size, lh, align, lines in ART:
        d, width, height = build(faces[font], size, lh, align, lines)
        w, h = round(width + 0.5), round(height + 0.5)
        if w > MAX_WIDTH:
            raise SystemExit(f'{name} is {w}px wide: break the line (at most {MAX_WIDTH}px)')
        css.append(f'.a-{name}{{--i:url("{data_uri(d, w, h)}");width:{w}px;height:{h}px}}')
        texts[name] = ' '.join(lines)
        print(f'{name:18} {w:4} x {h:3}')
    with open(os.path.join(UI, 'art.css'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(css) + '\n')
    with open(os.path.join(UI, 'art.js'), 'w', encoding='utf-8') as f:
        f.write('// Made by desktop/setup/tools/setup_art.py: what each outline says (for screen readers).\n')
        f.write('window.QS_ART = ' + json.dumps(texts, ensure_ascii=False, indent=1) + ';\n')


if __name__ == '__main__':
    main()
