# Azure integration lab

`gwim-it.ps1` builds a small Active Directory domain in Azure, runs every
integration suite in it, and deletes it all:

```powershell
az login
./gwim-it.ps1 all
```

While working on a change, keep the lab up and repeat only the middle step:

```powershell
./gwim-it.ps1 up      # build the lab
./gwim-it.ps1 test    # rebuild the servers and tests from your working copy, and run them
./gwim-it.ps1 down    # delete it
```

The lab costs money until `down` finishes. Logs are written to
`results/<name>/results/`.

The full guide is [docs/azure-testing.md](../../docs/azure-testing.md):

- [what you need and the options](../../docs/azure-testing.md#quick-start)
- [cost, and cleaning up forgotten labs](../../docs/azure-testing.md#cost-and-cleanup)
- [the machines, servers, accounts and suites](../../docs/azure-testing.md#how-the-test-stack-works)
- [what each script in this folder does](../../docs/azure-testing.md#how-the-script-works)
- [setting up the GitHub workflow](../../docs/azure-testing.md#running-in-github-actions)
- [adding tests, accounts, suites and servers](../../docs/azure-testing.md#adding-tests-and-suites)
- [troubleshooting](../../docs/azure-testing.md#troubleshooting)
