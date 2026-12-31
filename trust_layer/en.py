import re

TABLE = r"""
مقدار server\.(\w+) اعلام نشده|server.\1 is not declared
ابزار نام معتبر ندارد|tool has no valid name
name متنی اضافه کنید|add a string name
(name|version|owner|repository|license) را اضافه کنید|add \1
توضیح ابزار ناقص است|tool description is too short
کار و اثرات جانبی ابزار را توضیح دهید|describe the tool and its side effects
نشانه‌ی احتمالی تزریق دستور یا کاراکتر پنهان|possible prompt injection or hidden character
متن ابزار را دستی بررسی کنید|review the tool text by hand
نام ابزار دارای واژه‌ی حساس است: (.+?)|tool name contains sensitive term: \1
شرح ابزار و پیاده‌سازی واقعی را بررسی کنید|review the tool description and actual implementation
نام ابزار نشان‌دهنده‌ی دسترسی حساس است|tool name suggests sensitive access
دسترسی را محدود و تأیید کاربر را الزامی کنید|limit access and require user approval
ادعای readOnly با نام ابزار تناقض دارد|readOnly claim contradicts the tool name
annotation یا رفتار ابزار را اصلاح کنید|fix the annotation or the behavior
inputSchema با type=object وجود ندارد|no inputSchema with type=object
schema معتبر تعریف کنید|define a valid schema
properties نامعتبر است|properties is invalid
باید object باشد|it must be an object
تعریف پارامتر (.+?) نامعتبر است|invalid definition for parameter \1
schema پارامتر را object کنید|make the parameter schema an object
پارامتر (.+?) توضیح ندارد|parameter \1 has no description
description اضافه کنید|add a description
ورودی آزاد و حساس|unrestricted sensitive input
با enum یا pattern محدود کنید|restrict it with enum or pattern
تنظیمات سرور نامعتبر است|invalid server config
سرور از طریق shell اجرا می‌شود|server is launched through a shell
برنامه را مستقیم اجرا کنید|run the program directly
نسخه‌ی پکیج قفل نشده|package version is not pinned
نسخه‌ی دقیق را مشخص کنید|pin an exact version
دسترسی به کل فایل‌ها|access to all files
فقط پوشه‌ی لازم را بدهید|grant only the needed folder
راز احتمالی داخل فایل|possible secret stored in the file
مقدار را حذف، تعویض و از متغیر محیطی بخوانید|remove and rotate it, use an environment variable
اتصال بدون رمزنگاری \(http\)|unencrypted connection (http)
از https استفاده کنید|use https
نام ابزار تکراری است|duplicate tool name
نام یکتا بدهید|use a unique name
این گزارش گواهی امنیتی نیست\. هیچ ابزاری اجرا نشده است|This is not a security certification. No tool was executed
امتیاز ایستا|Static score
ارزیابی نشده|not assessed
یافته‌ها|Findings
راه‌حل|Fix
- هویت|- Identity
- مجوزها|- Permissions
- کیفیت Schema|- Schema quality
- نشانه‌های خطر|- Risk signals
- رفتار در اجرا|- Runtime behavior
فایل:|File:
"""


def to_english(report):
    for line in TABLE.strip().splitlines():
        persian, english = line.rsplit("|", 1)
        report = re.sub(persian, english, report)
    return report
