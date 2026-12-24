using 'main.bicep'

// gwim-it.ps1 sets these, so no secret reaches a file or a command line.
param resourceGroupName = readEnvironmentVariable('GWIM_IT_GROUP')
param location = readEnvironmentVariable('GWIM_IT_LOCATION')
param expiresUtc = readEnvironmentVariable('GWIM_IT_EXPIRES')
param vmSize = readEnvironmentVariable('GWIM_IT_VM_SIZE')
param adminPassword = readEnvironmentVariable('GWIM_IT_PASSWORD')
