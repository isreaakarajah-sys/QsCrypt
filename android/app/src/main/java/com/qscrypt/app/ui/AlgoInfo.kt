package com.qscrypt.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp

/** One encryption choice explained: how safe, how fast (1 to 5), who it suits, and why. */
data class AlgoInfo(val name: String, val sec: Int, val speed: Int, val who: String, val note: String, val rec: Boolean = false)

/** The same cards as on the PC (desktop/ui/js/screens/algoinfo.js). */
object Algo {
    val ea = mapOf(
        1 to AlgoInfo("AES", 5, 5, "الاختيار الأفضل لمعظم الناس", "المعيار العالمي، بمفتاح 256 بت. أغلب الهواتف والحواسيب تسرّعه في العتاد، فهو الأسرع بفارق كبير ولا يُعرف عنه ضعف عملي.", rec = true),
        2 to AlgoInfo("Serpent", 5, 2, "من يفضّل هامش أمان أكبر على السرعة", "من نهائيي مسابقة AES، بتصميم محافظ وجولات أكثر. أبطأ من AES بعدة مرات لأنه بلا تسريع عتادي."),
        3 to AlgoInfo("Twofish", 5, 3, "بديل جيد لمن لا يريد AES", "من نهائيي مسابقة AES أيضاً، وما زال بلا ثغرة عملية. أبطأ من AES وأسرع من Serpent."),
        4 to AlgoInfo("AES-Twofish", 5, 3, "حماية مضاعفة بسرعة مقبولة", "طبقتان بمفتاحين مستقلين: تبقى البيانات محمية لو كُسرت إحدى الخوارزميتين يوماً. أبطأ من AES وحده."),
        5 to AlgoInfo("AES-Twofish-Serpent", 5, 1, "أقصى حذر لبيانات طويلة العمر", "ثلاث طبقات، وهي الافتراضية في QsCrypt. أبطأ الخيارات، وتناسب الحاويات الصغيرة والملفات التي لا تُقرأ باستمرار."),
        6 to AlgoInfo("Serpent-AES", 5, 2, "حماية مضاعفة", "طبقتان؛ Serpent يحدّ السرعة."),
        7 to AlgoInfo("Serpent-Twofish-AES", 5, 1, "أقصى حذر", "ثلاث طبقات بترتيب آخر. بطيء."),
        8 to AlgoInfo("Twofish-Serpent", 5, 2, "حماية مضاعفة بلا AES", "طبقتان لا تعتمدان على AES."),
    )
    val kdf = mapOf(
        "normal" to AlgoInfo("Argon2id · عادي", 4, 4, "معظم الناس، ويُفتح بسرعة على الحاسوب والجوال", "64 ميغابايت من الذاكرة و3 تمريرات لكل محاولة تخمين: تخمين كلمة المرور بمعالجات الرسوميات بطيء ومكلف جداً.", rec = true),
        "strong" to AlgoInfo("Argon2id · قوي", 5, 3, "كلمات مرور أقصر، أو بيانات أهم", "256 ميغابايت و4 تمريرات: كل محاولة تخمين أغلى بنحو 5 مرات. الفتح يأخذ ثانية أو اثنتين."),
        "max" to AlgoInfo("Argon2id · أقصى", 5, 1, "الحاسوب فقط، لأقصى مقاومة للتخمين", "1 غيغابايت و4 تمريرات. الفتح أبطأ، وقد لا تكفي ذاكرة بعض الجوالات لفتحها."),
    )
}

/** A short card under a choice: the name, two rows of dots, who it suits and why. */
@Composable
fun AlgoCard(info: AlgoInfo?, kind: String) {
    if (info == null) return
    QsCard {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(info.name, style = T.item)
                Spacer(Modifier.width(8.dp))
                Text(kind, style = T.small)
                if (info.rec) {
                    Spacer(Modifier.width(8.dp))
                    Tag("موصى به", TagKind.Mint)
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("الأمان", style = T.small)
                Spacer(Modifier.width(6.dp))
                Dots(info.sec, Qs.mint)
                Spacer(Modifier.width(16.dp))
                Text("السرعة", style = T.small)
                Spacer(Modifier.width(6.dp))
                Dots(info.speed, Qs.brass)
            }
            Text("يناسب: ${info.who}", style = T.small.copy(color = Qs.ivory))
            Text(info.note, style = T.small)
        }
    }
}

@Composable
private fun Dots(n: Int, color: androidx.compose.ui.graphics.Color) {
    Row(horizontalArrangement = Arrangement.spacedBy(3.dp)) {
        for (i in 1..5) Box(Modifier.size(7.dp).clip(CircleShape).background(if (i <= n) color else Qs.surface2))
    }
}
