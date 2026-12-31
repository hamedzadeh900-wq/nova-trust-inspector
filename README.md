# NOVA Trust Inspector 0.1

بررسی ایستای فهرست ابزارهای MCP (خروجی tools/list) یا فایل mcpServers. فقط Python، بدون نصب پکیج.

    python -m unittest discover -s tests -t .
    python -m trust_layer inspect examples/tools.json -o report.md
    python -m trust_layer inspect examples/config.json
    python -m trust_layer list

کد خروج: 0 بدون یافته‌ی HIGH، 1 دارای HIGH، 2 خطا.

محدودیت‌ها: تشخیص بر اساس نام و الگوست و خطای مثبت و منفی دارد؛ رفتار واقعی تست نمی‌شود؛
وزن‌های امتیاز قراردادی و آزموده‌نشده‌اند.
