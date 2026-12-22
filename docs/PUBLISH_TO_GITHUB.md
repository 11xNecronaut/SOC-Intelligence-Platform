# Publish Aegis-SOC to GitHub

The integration package uses Git submodules for the two existing repositories and the official Wazuh Docker deployment. A normal file upload to GitHub does not create those Git submodule links. Initialize them locally before the first commit.

## First publication

1. Create an empty repository on GitHub named `Aegis-SOC`. Do not initialize it with a README, license or `.gitignore` because those files are already included here.
2. Extract the Aegis-SOC ZIP on your computer and open a terminal in the extracted `Aegis-SOC` directory.
3. Run:

   ```bash
   bash scripts/init-submodules.sh
   ```

   This initializes Git if necessary and attaches AegisRAG, Sigma Rule Analyzer and the pinned Wazuh Docker repository as submodules. It requires network access to GitHub.

4. Review the submodule pointers and files:

   ```bash
   git status
   git submodule status
   git diff -- .gitmodules
   ```

5. Set your Git identity if it is not already configured, then commit:

   ```bash
   git config user.name "YOUR_GITHUB_NAME"
   git config user.email "YOUR_GITHUB_EMAIL"
   git add .
   git commit -m "Initial Aegis-SOC integration platform"
   git branch -M main
   git remote add origin https://github.com/YOUR_USERNAME/Aegis-SOC.git
   git push -u origin main
   ```

6. Open the repository on GitHub and confirm the three submodule links are displayed. A future clone must use `git clone --recurse-submodules`.

## Before making the repository public

- Do not add `.env`, credentials, private certificates, agent keys, raw logs, screenshots containing hostnames/IPs, or personal data.
- Review the submodule paths and licenses.
- Run `bash scripts/validate-local.sh`.
- Check the rendered README and remove any local details you do not want public.
- Do not claim a live Wazuh/AegisRAG deployment has been tested unless you have executed the end-to-end workflow and recorded the results.
