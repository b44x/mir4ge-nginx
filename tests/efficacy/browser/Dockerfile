# Browsers for the efficacy benchmark's browser tier: the Playwright
# browsers of the base image and the matching Python package.  Runs on an
# internal Docker network, without internet.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble
RUN python3 -m pip install --no-cache-dir --break-system-packages playwright==1.66.1 \
 && python3 -c "from playwright.sync_api import sync_playwright"
USER pwuser
