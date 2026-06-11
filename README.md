# Unprotected_Machines

This workflow identifies machines listed in Active Directory or Entra that are missing from Sophos Central (MSP, EDB or single console), and flags devices as suspicious if they are reporting to the directory, but not to Sophos Central for over three days longer.
The Entra comparison focuses on devices that are either AzureDomainJoined or OnPremiseCoManaged.

Please follow the PDF guide

This script replaces the previous scripts Unprotected_Machines_EDB_MSP and Unprotected_Machines_Single_Tenant scripts into one script

v2026.6.10
Updated the HMTL report to a new modern design. It has an overview section at the top that can be used to filter.
It is now date stamped

v2026.3.10
No functional changes
The script will now return to the menu if MSAL is not installed and you are using Entra

v2025.11.1
Changed the code looking for \ or / at the end of the file path
Added AzureADJoinUsingWhiteGlove to the machines that will be audited

v2025.7
Fixed an issue where all machines may not be returned

v2025.4
Fixes an issue when using AD only. It would still try and authenticate with Entra.
Moved MSAL import so you don't have to install it if you are using AD only
Added MSAL import check
Added Bearer check
Added LDAP port check in case it is string

v2025.3
This is a big update. Entra is now supported.

v2025.1
Recoded how the last days are calculated. Milliseconds are now removed regardless of being present or not.

v2024.14
Swapped to the new version number format
Added a HTML report

v2.21
Fixed a unsupported hash type MD4 error

v2.19
Fixed an issue where the sub esate names may report incorrectly

v2.17
Fixed an issue where the script would fail when used with a Sophos Central Enterprise Dashboard or MSP

v2.16
The script will now check to see if machines have spoken to Active Directory and not to Sophos Central within 2 days of each other. This should find machines where they were rebuilt, are in Active Directory AND in Sophos Central, but have not had Sophos Central installed. If you have authenticated to Active Directory you should be able to speak to Sophos Central

v2.14
Fixed an issue when the script was run against a Sophos Central Enterprise Dashboard
