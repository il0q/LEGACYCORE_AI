# LEGACYCORE AI — Verification Engine v0.2

حزمة محلية لتدقيق تكافؤ حساب الفائدة بين ثلاثة مسارات:

1. مرجع Python مستقل باستخدام `Decimal` بدقة 80.
2. محاكي Python لسلوك النظام القديم (ليس مترجم COBOL ولا تشغيلًا لملف COBOL أصلي).
3. تنفيذ Rust يستخدم حسابًا صحيحًا وسيطًا بـ `i128` ثم تحويلًا آمنًا إلى `i64`.

توجد أيضًا فحوص Z3 لقواعد التقريب والحدود المحددة في النموذج، وواجهة FastAPI محلية، ولوحة React/Vite، واختبارات قبول.

## المعادلة والسياسة

```text
interest_cents = Round(balance_cents * rate_bps * days / 3,650,000)
new_balance_cents = balance_cents + interest_cents
```

- `0 <= rate_bps <= 20,000`
- `0 <= days <= 365`
- `abs(balance_cents) <= 10,000,000,000`
- أنماط التقريب: `HALF_EVEN` و`HALF_UP`.
- أي اختلاف أو نتيجة ناقصة أو مكررة أو غير متوقعة أو فشل تحقق يمنع `APPROVED`.
- `APPROVED` هنا نتيجة بوابة نموذجية واختبارات محلية، وليس اعتمادًا مصرفيًا أو إنتاجيًا.

## متطلبات Windows

ثبّت Python 3.11 أو أحدث، وRust عبر rustup/Cargo، وNode.js LTS. لا يحتاج المشروع إلى Docker.

## تشغيل الفحص الشامل

من جذر المجلد في PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\run_acceptance.ps1
```

يقوم السكربت بتثبيت متطلبات Python، وتنسيق Rust، وتشغيل اختبارات Rust، وبناء ملف Release، وتشغيل اختبارات Python، ثم تشغيل 10,000 سيناريو على الملف التنفيذي الحقيقي. يطبع ملفي الحالة والتقرير حتى عند فشل بوابة التحقق.

على Windows، `portalocker` اعتماد إلزامي للقفل بين العمليات؛ يتم تثبيته من `requirements.txt`. لا يوجد fallback إلى `msvcrt`.

## تشغيل API ولوحة التحكم

افتح نافذتين منفصلتين من PowerShell.

النافذة الأولى:

```powershell
.\scripts\start_api.ps1
```

النافذة الثانية:

```powershell
.\scripts\start_dashboard.ps1
```

افتح `http://127.0.0.1:5173`. تعمل API على `http://127.0.0.1:8000`.

المسارات:

- `GET /health`
- `POST /run?scenarios_count=10000`
- `GET /snapshot`
- `GET /report`
- `GET /gate`
- `GET /mismatches`

## التقارير

ينشأ التقرير في `reports/verification_report.json` والحالة في `reports/run_status.json`. الكتابة ذرية عبر ملف مؤقت ثم `os.replace`. يتضمن التقرير `run_id` وإصدار المخطط والسياسة وبصمة SHA-256. تتم إعادة قراءة التقرير المنشور والتحقق منه قبل تحويل حالة التشغيل إلى `COMPLETED`.

## حدود الإثبات

- فحوص Z3 تثبت خصائص الحساب والقيود الممثلة داخل النموذج فقط؛ لا تثبت صحة النظام بأكمله.
- محاكي COBOL هو محاكاة Python مستقلة، وليس تنفيذ COBOL أصليًا.
- لا تستخدم هذه الحزمة وحدها لإقرار ترحيل مالي إنتاجي. يلزم التحقق من مواصفات النظام القديم، والاختبار ببيانات معتمدة، ومراجعة مستقلة قبل أي استخدام إنتاجي.
- يجب أن تكون نتيجة الاختبار الفعلية من جهاز Windows لديك هي المرجع النهائي للبناء والتشغيل على Windows.
