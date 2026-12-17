FROM python:3.12-slim

# CVE-2026-8643: pip < 26.1.2 does not confine console_scripts/gui_scripts
# entry points to the install directory (path traversal, CWE-22).
# The base image ships its own pip, so upgrade it before installing anything,
# and fail the build if a vulnerable pip somehow remains.
RUN pip install --no-cache-dir --upgrade "pip>=26.1.2" \
 && python -c "import pip; v=tuple(int(x) for x in pip.__version__.split('.')[:3]); assert v >= (26,1,2), 'vulnerable pip ' + pip.__version__"

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 5000
CMD ["python", "-c", "import app; app.init_db(); app.app.run(host='0.0.0.0', port=5000)"]
