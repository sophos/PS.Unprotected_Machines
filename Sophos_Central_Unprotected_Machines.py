# Copyright 2019-2020 Sophos Limited
#
# Licensed under the GNU General Public License v3.0(the "License"); you may
# not use this file except in compliance with the License.
#
# You may obtain a copy of the License at:
# https://www.gnu.org/licenses/gpl-3.0.en.html
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied. See the License for the specific language governing permissions and
# limitations under the License.
#
#
# Sophos_Central_Unprotected_Machines.py
#
# Compares machines in Active Directory or Entra to machines in Sophos Central in all sub estates
# Machines NOT in Sophos Central will be exported to a csv and html report
# Suspicious machines are also added. These are machines that have not communicated to Sophos Central for more
# than three days after the last directory communication (could be a rebuild. Sophos Central was not re-installed)
#
# Thanks to Greg for helping with the beta testing of Entra support
# By: Michael Curtis
# Date: 29/5/2020
# Version v2026.6.10
# README: This script is an unsupported solution provided by
# Sophos Professional Services

# Class to add colours to the console output
class bcolors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


import requests
import csv
import configparser
# Used in the Bearer check
import sys
# Import datetime modules
from datetime import date
from datetime import datetime
from datetime import timedelta
from datetime import timezone
#Import OS to allow to check which OS the script is being run on
import os
# Import getpass for AD password input
import getpass
# From the LDAP module import required objects
# https://ldap3.readthedocs.io/searches.html
# from ldap3 import Server, Connection, SIMPLE, SYNC, ALL, SASL, NTLM, SUBTREE
from ldap3 import Server, Connection, SIMPLE, SUBTREE
# This list will hold all the computers
list_of_machines_in_central = []
list_of_machines_in_central_with_days = []
# This list will hold all the computers not in Central
list_of_ad_computers_not_in_central = []
# This list will hold all the sub estates
sub_estate_list = []
# This list will hold all the computers in AD
list_of_computers_in_ad = []
# Put the machine name here to break on this machine
# debug_machine = 'MacBook Pro'
debug_machine = 'mc-nuc-winxi'
# Get todays date and time
today = date.today()
now = datetime.now()
time_stamp = str(now.strftime("%d%m%Y_%H-%M-%S"))

# Sophos Central Code

# Get Access Token - JWT in the documentation
def get_bearer_token(client, secret, url):
    d = {
                'grant_type': 'client_credentials',
                'client_id': client,
                'client_secret': secret,
                'scope': 'token'
            }
    request_token = requests.post(url, auth=(client, secret), data=d)
    json_token = request_token.json()
    if request_token.status_code != 200:
        print(f"{bcolors.FAIL}Failed to get token. Check you API keys and network connection to Sophos Central: Code {request_token.status_code}{bcolors.ENDC}")
        sys.exit(1)
    headers = {'Authorization': str('Bearer ' + json_token['access_token'])}
    return headers

def get_whoami():
    # We now have our JWT Access Token. We now need to find out if we are a Partner or Organization
    # Partner = MSP
    # Organization = Sophos Central Enterprise Dashboard
    # The whoami URL
    whoami_url = 'https://api.central.sophos.com/whoami/v1'
    request_whoami = requests.get(whoami_url, headers=headers)
    whoami = request_whoami.json()
    # MSP or Sophos Central Enterprise Dashboard
    # We don't use this variable in this script. It returns the organization type
    organization_type = whoami["idType"]
    if whoami["idType"] == "partner":
        organization_header= "X-Partner-ID"
    elif whoami["idType"] == "organization":
        organization_header = "X-Organization-ID"
    else:
        organization_header = "X-Tenant-ID"
    organization_id = whoami["id"]
    # The region_url is used if Sophos Central is a tenant
    region_url = whoami.get('apiHosts', {}).get("dataRegion", None)
    return organization_id, organization_header, organization_type, region_url

def get_all_sub_estates():
    # Add X-Organization-ID to the headers dictionary
    headers[organization_header] = organization_id
    # URL to get the list of tenants
    # Request all tenants
    request_sub_estates = requests.get(f"{'https://api.central.sophos.com/'}{organization_type}{'/v1/tenants?pageTotal=True'}", headers=headers)
    # Convert to JSON
    sub_estate_json = request_sub_estates.json()
    # Find the number of pages we will need to search to get all the sub estates
    total_pages = sub_estate_json["pages"]["total"]
    # Set the keys you want in the list
    sub_estate_keys = ('id', 'name', 'dataRegion', 'showAs')
    while (total_pages != 0):
    #Paged URL https://api.central.sophos.com/organization/v1/tenants?page=2 add total pages in a loop
        request_sub_estates = requests.get(f"{'https://api.central.sophos.com/'}{organization_type}{'/v1/tenants?page='}{total_pages}", headers=headers)
        sub_estate_json = request_sub_estates.json()
        #Add the tenants to the sub estate list
        for all_sub_estates in sub_estate_json["items"]:
            #Make a temporary Dictionary to be added to the sub estate list
            sub_estate_dictionary = {key:value for key, value in all_sub_estates.items() if key in sub_estate_keys}
            sub_estate_list.append(sub_estate_dictionary)
            print(f"Sub Estate - {sub_estate_dictionary['name']}. Sub Estate ID - {sub_estate_dictionary['id']}")
        total_pages -= 1
    # Remove X-Organization-ID from headers dictionary. We don't need this anymore
    del headers[organization_header]
    if show_sse_menu == 1:
        # Print list of sub estates
        for index, sub_estate_name in enumerate(sub_estate_list):
            print(index, "-", sub_estate_name)
        # Choose the sub estate you want to audit
        choice = input("Which sub estate do you want to audit? Enter the number or A for all: ")
        if choice.lower() != 'a':
            choice = int(choice)
            # Get the sub estate details from sub_estate_list
            temp = sub_estate_list[choice]
            # Clear the list. At this point it contains all the sub estates
            sub_estate_list.clear()
            # Add the sub estate you want to audit back into the empty sub_estate_list
            sub_estate_list.append(temp)
    print(f"Sub Estates Found: {(len(sub_estate_list))}")

def get_all_computers(sub_estate_token, url, sub_estate_name):
    # Get all Computers from sub estates
    print(f'Retrieving machines from - {sub_estate_name}')
    # Add pageSize to url
    pagesize = 500
    # url = (f"{url}{'/endpoints?pageSize=500'}")
    url = f"{url}{'/endpoints?pageSize='}{pagesize}{'&sort=id:desc'}{'&view=full'}"
    computers_url = url
    # Loop while the page_count is not equal to 0. We have more computers to query
    page_count = 1
    while page_count != 0:
        #Sub estate to be searched
        sub_estate_id = sub_estate_token
        #Add X-Tenant-ID to the headers dictionary
        headers['X-Tenant-ID'] = sub_estate_id
        #Request all Computers
        request_computers = requests.get(computers_url, headers=headers)
        #Convert to JSON
        computers_json = request_computers.json()
        #Set the keys you want in the list
        computer_keys = ('hostname',
                         'lastSeenAt')
        if request_computers.status_code == 403:
            print(f"No access to sub estate - {sub_estate_name}. Status Code - {request_computers.status_code}")
            break
        #Add the computers to the computers list
        for all_computers in computers_json["items"]:
            # Make a temporary Dictionary to be added to the sub estate list
            computer_dictionary = {key:value for key, value in all_computers.items() if key in computer_keys}
            # Old Code - central_computer_name = computer_dictionary['hostname']
            if 'lastSeenAt' in computer_dictionary.keys():
                computer_dictionary['Last_Seen'] = get_days_since_last_seen_sophos(computer_dictionary['lastSeenAt'])
            # Make Computer Name Upper Case for consistency
            # Check hostname exists
            if 'hostname' in computer_dictionary.keys():
                computer_dictionary['hostname'] = computer_dictionary['hostname'].upper()
                list_of_machines_in_central.append(computer_dictionary['hostname'])
                list_of_machines_in_central_with_days.append(computer_dictionary)
                # Need to make a new list here
                # Debug code. Uncomment the line below if you want to find the machine cause the error
                print(computer_dictionary['hostname'])
                # This line allows you to debug on a certain computer. Add computer name
                if 'CHE-LIBCT-01-13' == computer_dictionary['hostname']:
                    print('Add breakpoint here')
        # Check to see if you have more than 500 machines by checking if nextKey exists
        # We need to check if we need to page through lots of computers
        if 'nextKey' in computers_json['pages']:
            next_page = computers_json['pages']['nextKey']
            # Change URL to get the next page of computers
            # Example https://api-us01.central.sophos.com/endpoint/v1/endpoints?pageFromKey=<next-key>
            computers_url = f"{url}{'&pageFromKey='}{next_page}"
        else:
            # If we don't get another nextKey set page_count to 0 to stop looping
            page_count = 0

def get_days_since_last_seen_sophos(report_date):
    try:
        dt = datetime.strptime(report_date, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        dt = datetime.strptime(report_date, "%Y-%m-%dT%H:%M:%S%z")

    # Remove microseconds and convert to date
    convert_last_seen_to_a_date = dt.replace(microsecond=0).date()

    # Today's date in UTC to match the timezone of the report date
    today = datetime.now(timezone.utc).date()

    days = (today - convert_last_seen_to_a_date).days
    return days


# Directory Code

# Entra Authentication
def get_entra_access_token(tenant_id, client_id, client_secret):
    # Get an access token using client credentials flow
    app = ConfidentialClientApplication(
        client_id=client_id,
        client_credential=client_secret,
        authority=f"https://login.microsoftonline.com/{tenant_id}"
    )

    # The scope needed for Device operations
    scopes = ["https://graph.microsoft.com/.default"]

    result = app.acquire_token_for_client(scopes=scopes)

    if "access_token" in result:
        return result["access_token"]
    else:
        error_description = result.get("error_description", "Unknown error")
        raise Exception(f"Failed to acquire token: {error_description}")

# Get Entra Devices
def get_all_entra_devices(entra_access_token,list_all_machines):

    # Get all devices from Microsoft Graph API with pagination support
    # Including all join type related fields without interpretation

    # Contains the filtered devices
    entra_devices = []
    # NContains all the machines in Entra
    devices = []
    # Not used a present. Used as a comparison
    company_owned_devices = []
    # Request all relevant join type fields directly from the API
    next_link = "https://graph.microsoft.com/v1.0/devices?$select=id,displayName,approximateLastSignInDateTime,registrationDateTime,accountEnabled,deviceMetadata,managementType,enrollmentType,trustType,deviceOwnership,operatingSystem,operatingSystemVersion,joinType,mdmAppId,alternativeSecurityIds,physicalIds"

    headers = {
        "Authorization": f"Bearer {entra_access_token}",
        "Content-Type": "application/json"
    }

    while next_link:
        response = requests.get(next_link, headers=headers)
        if response.status_code == 200:
            data = response.json()
            devices.extend(data["value"])

            # Check if there are more pages
            next_link = data.get("@odata.nextLink", None)
        else:
            print(f"Error fetching devices: {response.status_code}")
            print(response.text)
            break

    # Uses list_all_machines settings to either list all machines (1) or only the filtered list (0)
    if list_all_machines == 0:
        # Filter out the machines that are NOT AzureDomainJoined or OnPremiseCoManaged or AzureADJoinUsingWhiteGlove
        for machines in devices:
            if machines['enrollmentType'] == "AzureDomainJoined" or machines['enrollmentType'] == "OnPremiseCoManaged" or machines['enrollmentType'] == "AzureADJoinUsingWhiteGlove":
                entra_devices.append(machines)
    else:
        # Adds all machines currently in Entra
        entra_devices = devices
    # for machines in devices:
    #    if machines['enrollmentType'] == "AzureDomainJoined" or machines['enrollmentType'] == "OnPremiseCoManaged" or machines['enrollmentType'] == "AzureADJoinUsingWhiteGlove":
    #        company_owned_devices.append(machines)
    return entra_devices

# Get AD computers
def get_ad_computers(search_domain, search_user, search_password, domain_controller, ldap_port):
    if ldap_port == 636:
        ldap_server = Server(domain_controller, port=ldap_port, use_ssl=True, get_info=SUBTREE)
        print('LDAPS is being used over port 636')
    else:
        ldap_server = Server(domain_controller, port=ldap_port, use_ssl=False, get_info=SUBTREE)
        print('LDAP is being used over port 389')
    #server_query = Connection(ldap_server, search_user, search_password, auto_bind=True, authentication=NTLM)
    server_query = Connection(ldap_server, search_user, search_password, authentication=SIMPLE,
                             auto_bind=True)
    computers_in_ad = server_query.extend.standard.paged_search(search_base=search_domain,
                                                          search_filter='(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))',
                                                          search_scope=SUBTREE,
                                                          # Sets the search attributes to the name and lastLogonTimestamp
                                                          attributes=['cn', 'lastLogonTimestamp',
                                                                      'operatingSystem', 'dn'],
                                                          paged_size=5,
                                                          generator=False)
    return (computers_in_ad)

# Compare machines from the directory chosen to Sophos Central
def compare_central_to_directory(computers_in_directory):
    print(f"{bcolors.OKGREEN}Comparing Sophos Central machines to Active Directory{bcolors.ENDC}")
    total_computers_in_ad = 0
    total_computers_in_central_and_ad = 0
    for entry in computers_in_directory:
        if 'attributes' in entry:
            # Sets computer attributes to the name, OS and lastLogonTimestamp
            computer_attributes = str(entry['attributes'])
            # Characters to be removed
            remove_characters_from_computer_attributes = ['[', '{', "'", "}", "]"," "]
            for remove_each_character in remove_characters_from_computer_attributes:
                computer_attributes = computer_attributes.replace(remove_each_character, '')
            # Split computer_attribtues at the , and then the :
            cn_only = computer_attributes.split(',')[0]
            cn_only = cn_only.split(':')[1]
            timestamp_only = computer_attributes.split(',')[2]
            timestamp_only = timestamp_only.split(':')[1]
            os_only = computer_attributes.split(',')[1]
            os_only = os_only.split(':')[1]
            # Checks to see if the os_only contains just numbers. If so, it is the timestamp and should changed
            if os_only.isdecimal():
                timestamp_only = os_only
                os_only ="Unknown"
            if os_only == "":
                os_only = 'Unknown'
            # Adds the split above to the dictionary_of_computers
            dictionary_of_ad_computers = {}
            dictionary_of_ad_computers['cn'] = cn_only
            dictionary_of_ad_computers['operatingSystem'] = os_only
            dictionary_of_ad_computers['lastLogonTimestamp'] = timestamp_only
            total_computers_in_ad += 1
            # This line allows you to debug on a certain computer. Add computer name
            if 'MC-NUC-DCIII' == cn_only:
                print('Add breakpoint here')
            #Get number of day since last logon. Check to see if lastLogonTimestamp is present
            if dictionary_of_ad_computers.get('lastLogonTimestamp') != "":
                dictionary_of_ad_computers['LastSeen'] = get_days_since_last_seen_ad_windows(dictionary_of_ad_computers.get('lastLogonTimestamp'))
            else:
                # Machines with no time stamp are set to 10000 days for better sorting later
                dictionary_of_ad_computers['LastSeen'] = 10000
            ad_computer_name = dictionary_of_ad_computers.get('cn')
            # Make Computer Name Upper Case for consistency
            ad_computer_name = ad_computer_name.upper()
            # Remove the computer name from the DN
            dn_only = entry['dn'].split(',',1)[-1]
            dictionary_of_ad_computers['dn'] = dn_only
            # Remove Microsoft time stamp from the dictionary
            del dictionary_of_ad_computers['lastLogonTimestamp']
            # If the computer is not in Central add it to list_of_ad_computers_not_in_central
            if ad_computer_name not in set_of_machines_in_central:
                # Add dictionary_of_computers to list_of_ad_computers
                # Changes the CN value to upper case to help the sort later
                dictionary_of_ad_computers['cn'] = ad_computer_name
                dictionary_of_ad_computers['Status'] = 'Unprotected'
                dictionary_of_ad_computers['LastCentralMessage'] = 'N/A'
                list_of_ad_computers_not_in_central.append(dictionary_of_ad_computers)
                print("a", end='')
            else:
                print("c", end='')
                total_computers_in_central_and_ad += 1
            # Add all AD machines to a list for later comparison
            list_of_computers_in_ad.append(dictionary_of_ad_computers)
    return total_computers_in_ad, total_computers_in_central_and_ad

# Convert the last login time stamp from Microsoft time to days
def get_days_since_last_seen_ad_windows(last_logon_date):
    # https://gist.github.com/caot/f57fbf419d6b37d53f6f4a525942cafc
    # https://www.programiz.com/python-programming/datetime/strptime
    # Converts report_date from a string into a DataTime
    convert_last_logon_date_to_int = int(last_logon_date)
    if convert_last_logon_date_to_int == 0:
        return None
    epoch_start = datetime(year=1601, month=1, day=1)
    seconds_since_epoch = convert_last_logon_date_to_int / 10 ** 7
    converted_timestamp = epoch_start + timedelta(seconds=seconds_since_epoch)
    # Remove the time from convert_last_seen_to_a_date
    converted_timestamp = datetime.date(converted_timestamp)
    days = (today - converted_timestamp).days
    return days

def get_days_since_last_seen_entra(lastSignInTime):
    date_formats_to_try = [
        "%Y-%m-%d %I:%M %p",
        "%d/%m/%Y %H:%M",
        "%Y-%m-%d",
        "%d/%m/%Y",
    ]

    # reported_date = filtered_row['approximateLastSignInDateTime']
    parsed_date = None
    for date_format in date_formats_to_try:
        try:
            parsed_date = datetime.strptime(lastSignInTime.strip(), date_format)
            break
        except ValueError:
            continue
    if parsed_date:
        days_since_last_seen_in_entra = (datetime.now() - parsed_date).days
    else:
        days_since_last_seen_in_entra = 10000  # Default if date can't be parsed
    # filtered_row['days_since_last_signin'] = days_since
    return days_since_last_seen_in_entra

# Compare last Sophos Central message days to directory days. Mark suspicious if great than 3 days
def compare_last_ad_logon_to_last_central_time(list_of_computers_in_ad,list_of_machines_in_central_with_days):
    dictionary_of_suspicious_computers = {}
    for ad_hostname in list_of_computers_in_ad:
        a_hostname = ad_hostname['cn']
        ad_days = ad_hostname['LastSeen']
        for central_hostname in list_of_machines_in_central_with_days:
            c_hostname = central_hostname['hostname']
            c_days = central_hostname['Last_Seen']
            if a_hostname == c_hostname:
                # Puts in a buffer of three days between AD and Central before the machine becomes suspicious
                if ad_days < c_days -2:
                    dictionary_of_suspicious_computers['Status'] = 'Suspicious'
                    dictionary_of_suspicious_computers['LastCentralMessage'] = c_days
                    dictionary_of_suspicious_computers.update(ad_hostname)
                    list_of_ad_computers_not_in_central.append(dictionary_of_suspicious_computers.copy())
                if a_hostname == 'MC-NUC-SGNI':
                    print()

# Writes the CSV report
def print_report(cloud_directory):
    full_report_path = f"{report_file_path}{report_name}{time_stamp}{'.csv'}"
    # Customise the column headers
    report_column_names = ['Status',
                  'Hostname Machine',
                  'Operating System',
                  'Last AD Login (Days)',
                  'DN',
                  'Last Central Message (Days)',
                           ]
    # Customise the column order
    report_column_order = ['Status',
                           'cn',
                           'operatingSystem',
                           'LastSeen',
                           'dn',
                           'LastCentralMessage',
                           ]
    # Add serial number to the report. Not used at present
    # Added DeviceID to the report
    # The above are only used with Entra
    if cloud_directory == 1:
        # report_column_names.append('Serial Number')
        # report_column_order.append('serial Number')
        report_column_names.append('Device ID')
        report_column_order.append('deviceID')
        report_column_names.append('Management Type')
        report_column_order.append('managementType')
    with open(full_report_path, 'w', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['Percentage Protected', unprotected_percentage])
        writer.writerow(report_column_names)
    with open(full_report_path, 'a+', encoding='utf-8', newline='') as output_file:
            dict_writer = csv.DictWriter(output_file, report_column_order)
            dict_writer.writerows(list_of_ad_computers_not_in_central)

# Writes the HTML report
def print_html_report(cloud_directory):
    # Custom column headers and order
    headers = ['Status', 'Hostname Machine', 'Operating System', 'Last AD Login (Days)', 'DN', 'Last Central Message (Days)']
    column_order = ['Status', 'cn', 'operatingSystem', 'LastSeen', 'dn', 'LastCentralMessage']
    numeric_fields = ['LastSeen', 'LastCentralMessage']  # Columns that require numeric filtering
    if cloud_directory == 1:
        headers.append('Device ID')
        column_order.append('deviceID')
        headers.append('Management Type')
        column_order.append('managementType')

    # Count unprotected and suspicious machines for the summary cards
    unprotected_count = sum(1 for c in list_of_ad_computers_not_in_central if c.get('Status') == 'Unprotected')
    suspicious_count = sum(1 for c in list_of_ad_computers_not_in_central if c.get('Status') == 'Suspicious')

    # Start HTML content with modern styling and filter script
    html_content = '''
    <html>
    <head>
        <title>Machines at risk of not having Sophos Central installed</title>
        <style>
            * { box-sizing: border-box; margin: 0; padding: 0; }
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f4f6f9; color: #333; padding: 30px; }
            .container { max-width: 1400px; margin: 0 auto; }
            h1 { color: #1a56db; font-size: 22px; font-weight: 600; margin-bottom: 6px; }
            .report-date { font-size: 12px; color: #999; margin-bottom: 20px; }
            /* Summary cards shown above the table - clickable to filter the table by status */
            .summary { display: flex; gap: 16px; margin-bottom: 24px; }
            .summary-card { background: white; border-radius: 10px; padding: 16px 24px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); cursor: pointer; border: 2px solid transparent; transition: box-shadow 0.15s, border-color 0.15s; }
            .summary-card:hover { box-shadow: 0 3px 10px rgba(0,0,0,0.12); }
            .summary-card.unprotected.active { border-color: #dc2626; box-shadow: 0 3px 10px rgba(220,38,38,0.15); }
            .summary-card.suspicious.active { border-color: #d97706; box-shadow: 0 3px 10px rgba(217,119,6,0.15); }
            .summary-card .label { font-size: 13px; color: #666; font-weight: 500; margin-bottom: 4px; }
            .summary-card .count { font-size: 32px; font-weight: 700; }
            .summary-card.unprotected .count { color: #dc2626; }
            .summary-card.suspicious .count { color: #d97706; }
            .summary-card.protected .count { color: #1a56db; }
            /* Small italic disclaimer text inside a summary card */
            .summary-card .sublabel { font-size: 11px; color: #888; margin-top: 4px; font-style: italic; max-width: 220px; line-height: 1.4; }
            /* Toolbar row between summary cards and the table */
            .table-toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
            #row-counter { font-size: 13px; color: #666; }
            .btn-clear { background: white; border: 1px solid #d1d5db; color: #555; padding: 6px 14px; border-radius: 6px; font-size: 12px; cursor: pointer; }
            .btn-clear:hover { background: #f3f4f6; border-color: #9ca3af; }
            /* Main table card */
            .card { background: white; border-radius: 12px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); overflow: hidden; }
            table { width: 100%; border-collapse: collapse; }
            thead th { background-color: #1a56db; color: white; padding: 12px 14px; text-align: left; font-size: 13px; font-weight: 600; }
            /* Filter input row */
            .filter-row td { background: #f8fafc; padding: 6px 8px; border-bottom: 2px solid #e5e7eb; }
            .filter-row input { width: 100%; padding: 6px 10px; border: 1px solid #d1d5db; border-radius: 6px; font-size: 12px; outline: none; }
            .filter-row input:focus { border-color: #1a56db; box-shadow: 0 0 0 2px rgba(26,86,219,0.15); }
            tbody tr { border-bottom: 1px solid #f0f0f0; }
            tbody tr:hover { background: #f8fafc; }
            tbody td { padding: 10px 14px; font-size: 13px; }
            /* Status pills - red for Unprotected, yellow for Suspicious */
            .pill { display: inline-block; padding: 3px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; }
            .pill-red { background: #fee2e2; color: #991b1b; }
            .pill-yellow { background: #fef3c7; color: #92400e; }
        </style>
        <script>
            function applyFilter(cellValue, filterValue) {
                let operator = '';
                let value;

                if (filterValue.includes('>=')) { operator = '>='; value = parseFloat(filterValue.split('>=')[1].trim()); }
                else if (filterValue.includes('>')) { operator = '>'; value = parseFloat(filterValue.split('>')[1].trim()); }
                else if (filterValue.includes('<=')) { operator = '<='; value = parseFloat(filterValue.split('<=')[1].trim()); }
                else if (filterValue.includes('<')) { operator = '<'; value = parseFloat(filterValue.split('<')[1].trim()); }
                else if (filterValue.includes('=')) { operator = '='; value = parseFloat(filterValue.split('=')[1].trim()); }
                else { return cellValue.includes(filterValue); }

                return evaluateComparison(cellValue, operator, value);
            }

            function evaluateComparison(cellValue, operator, value) {
                const numericValue = parseFloat(cellValue);
                switch (operator) {
                    case '>=': return numericValue >= value;
                    case '>': return numericValue > value;
                    case '<=': return numericValue <= value;
                    case '<': return numericValue < value;
                    case '=': return numericValue === value;
                    default: return false;
                }
            }

            function filterTable() {
                const filters = document.querySelectorAll('input');
                const table = document.getElementById('dataTable');
                const rows = table.getElementsByTagName('tr');

                for (let i = 2; i < rows.length; i++) {  // Start filtering from the 3rd row
                    let shouldDisplay = true;
                    const cells = rows[i].getElementsByTagName('td');

                    for (let j = 0; j < filters.length; j++) {
                        const filterValue = filters[j].value.toLowerCase();
                        const cellValue = cells[j].textContent.toLowerCase();

                        if (filterValue) {
                            if (filters[j].classList.contains('numeric')) {  // Numeric field check
                                if (!applyFilter(cellValue, filterValue)) {
                                    shouldDisplay = false;
                                    break;
                                }
                            } else {
                                if (!cellValue.includes(filterValue)) {
                                    shouldDisplay = false;
                                    break;
                                }
                            }
                        }
                    }
                    rows[i].style.display = shouldDisplay ? '' : 'none';
                }
                // Update the row counter to reflect how many rows are currently visible
                const visibleRows = Array.from(rows).slice(2).filter(r => r.style.display !== 'none').length;
                const totalRows = rows.length - 2;
                document.getElementById('row-counter').textContent = 'Showing ' + visibleRows + ' of ' + totalRows + ' machines';
            }

            function clearAllFilters() {
                // Clear every filter input in the filter row
                document.querySelectorAll('.filter-row input').forEach(input => input.value = '');
                // Remove the active highlight from all summary cards
                document.querySelectorAll('.summary-card').forEach(c => c.classList.remove('active'));
                filterTable();
            }

            function filterByStatus(status) {
                // Get the Status filter input (first input in the filter row)
                const statusInput = document.querySelector('.filter-row input');
                const card = document.getElementById('card-' + status.toLowerCase());

                // Toggle: clicking the same active card clears the filter
                if (statusInput.value.toLowerCase() === status.toLowerCase()) {
                    statusInput.value = '';
                    card.classList.remove('active');
                } else {
                    // Clear active state from all cards, then activate the clicked one
                    document.querySelectorAll('.summary-card').forEach(c => c.classList.remove('active'));
                    statusInput.value = status;
                    card.classList.add('active');
                }
                filterTable();
            }
        </script>
    </head>
    <body>
        <div class="container">
            <h1>Machines at risk of not having Sophos Central installed</h1>
            <p class="report-date">Generated: ''' + now.strftime("%d %B %Y at %H:%M") + '''</p>
            <div class="summary">
                <div class="summary-card unprotected" id="card-unprotected" onclick="filterByStatus('Unprotected')">
                    <div class="label">Unprotected</div>
                    <div class="count">''' + str(unprotected_count) + '''</div>
                </div>
                <div class="summary-card suspicious" id="card-suspicious" onclick="filterByStatus('Suspicious')">
                    <div class="label">Suspicious</div>
                    <div class="count">''' + str(suspicious_count) + '''</div>
                </div>
                <div class="summary-card protected">
                    <div class="label">Protected</div>
                    <div class="count">~''' + str(unprotected_percentage) + '''%</div>
                    <div class="sublabel">Guide only — stale AD records will affect this figure</div>
                </div>
            </div>
            <div class="table-toolbar">
                <div id="row-counter">Showing ''' + str(len(list_of_ad_computers_not_in_central)) + ''' of ''' + str(len(list_of_ad_computers_not_in_central)) + ''' machines</div>
                <button class="btn-clear" onclick="clearAllFilters()">Clear all filters</button>
            </div>
            <div class="card">
                <table id="dataTable">
                    <thead><tr>'''

    # Create table headers
    for header in headers:
        html_content += f'<th>{header}</th>'
    html_content += '</tr></thead>'

    # Create filter inputs row
    html_content += '<tr class="filter-row">'
    for col in column_order:
        if col in numeric_fields:  # Numeric field
            html_content += f'<td><input type="text" onkeyup="filterTable()" placeholder="Filter {col} (>, <, =)..." class="numeric"></td>'
        else:
            html_content += f'<td><input type="text" onkeyup="filterTable()" placeholder="Filter {col}..."></td>'
    html_content += '</tr>'

    # Populate table rows with data
    html_content += '<tbody>'
    for computer in list_of_ad_computers_not_in_central:
        html_content += '<tr>'
        for col in column_order:
            value = computer.get(col, 'N/A')  # Default to 'N/A' if the key is missing
            # Render the Status column as a coloured pill badge
            if col == 'Status':
                if value == 'Unprotected':
                    html_content += f'<td><span class="pill pill-red">{value}</span></td>'
                elif value == 'Suspicious':
                    html_content += f'<td><span class="pill pill-yellow">{value}</span></td>'
                else:
                    html_content += f'<td>{value}</td>'
            else:
                html_content += f'<td>{value}</td>'
        html_content += '</tr>'
    html_content += '</tbody>'

    # Close HTML tags
    html_content += '''
                </table>
            </div>
        </div>
    </body>
    </html>'''

    # Write HTML content to file
    full_report_path = f"{report_file_path}{report_name}{time_stamp}.html"
    with open(full_report_path, 'w') as file:
        file.write(html_content)

    print(f'HTML report created at: {full_report_path}')

def compare_central_to_entra(computers_in_entra):
    print(f"{bcolors.OKGREEN}Comparing Sophos Central machines to Entra{bcolors.ENDC}")
    total_computers_in_ad = 0
    total_computers_in_central_and_directory = 0
    for computer in computers_in_entra:
            dictionary_of_ad_computers = {}
            dictionary_of_ad_computers['cn'] = computer['displayName']
            dictionary_of_ad_computers['operatingSystem'] = computer['operatingSystem']
            # dictionary_of_ad_computers['lastLogonTimestamp'] = timestamp_only
            total_computers_in_ad += 1
            # This line allows you to debug on a certain computer. Add computer name
            if debug_machine == computer['displayName']:
                print('Add breakpoint here')
            # Get number of days since last logon. Check if 'approximateLastSignInDateTime' is present and valid
            last_seen_str = computer.get('approximateLastSignInDateTime')
            if last_seen_str:
                try:
                    dt = datetime.fromisoformat(last_seen_str.replace('Z', '+00:00'))
                    dictionary_of_ad_computers['LastSeen'] = (datetime.now(dt.tzinfo) - dt).days
                except ValueError:
                    dictionary_of_ad_computers['LastSeen'] = 10000
            else:
                dictionary_of_ad_computers['LastSeen'] = 10000
            ad_computer_name = dictionary_of_ad_computers.get('cn')
            # Make Computer Name Upper Case for consistency
            ad_computer_name = ad_computer_name.upper()
            # dictionary_of_ad_computers['dn'] = computer['trustType']
            dictionary_of_ad_computers['dn'] = computer['enrollmentType']
            dictionary_of_ad_computers['managementType'] = computer['managementType']
            # If the computer is not in Central add it to list_of_ad_computers_not_in_central
            if ad_computer_name not in set_of_machines_in_central:
                # Add dictionary_of_computers to list_of_ad_computers
                # Changes the CN value to upper case to help the sort later
                dictionary_of_ad_computers['cn'] = ad_computer_name
                dictionary_of_ad_computers['Status'] = 'Unprotected'
                dictionary_of_ad_computers['LastCentralMessage'] = 'N/A'
                dictionary_of_ad_computers['deviceID'] = computer['id']
                # dictionary_of_ad_computers['Serial Number'] = computer['serialNumber']
                list_of_ad_computers_not_in_central.append(dictionary_of_ad_computers)
                print("a", end='')
            else:
                print("c", end='')
                # Add the deviceID is case it is needed later
                dictionary_of_ad_computers['deviceID'] = computer['id']
                total_computers_in_central_and_directory += 1
            # Add all AD machines to a list for later comparison
            list_of_computers_in_ad.append(dictionary_of_ad_computers)
    return total_computers_in_ad, total_computers_in_central_and_directory

# Read the config file
def read_config():
    config = configparser.ConfigParser()
    config.read('Sophos_Central_Unprotected_Machines.config')
    config.sections()
    client_id = config['DEFAULT']['ClientID']
    client_secret = config['DEFAULT']['ClientSecret']
    if client_secret == '':
        client_secret = getpass.getpass(prompt='Enter Client Secret: ', stream=None)
    report_name = config['REPORT']['ReportName']
    report_file_path = config['REPORT']['ReportFilePath']
    search_domain = config['DOMAIN']['SearchDomain']
    search_user = config['DOMAIN']['SearchUser']
    domain_controller = config['DOMAIN']['DomainController']
    ldap_port = config['DOMAIN']['LDAPPort']
    # Check the port has been set. If Entra is being used then this will be string
    try:
        ldap_port = int(ldap_port)
    except (ValueError, TypeError):
        ldap_port = 636
    entra_client_id = config['Entra']['Entra_ClientID']
    entra_tenant_id = config['Entra']['Entra_TenantID']
    entra_client_secret = config['Entra']['Entra_ClientSecret']
    if entra_client_secret == '':
        entra_client_secret = getpass.getpass(prompt='Enter Entra Client Secret: ', stream=None)
    show_sse_menu = config.getint('EXTRA_FIELDS','Show_sse_menu')
    list_all_machines = config.getint('EXTRA_FIELDS','List_all_machines')
    #Checks if the last character of the file path contanins a \ or / if not add one
    # if report_file_path[-1].isalpha():
    #     if os.name != "posix":
    #         report_file_path = report_file_path + "\\"
    #     else:
    #         report_file_path = report_file_path + "/"
    # Checks if the last character of the file path contains a \ or / if not add one
    if not report_file_path.endswith(('\\', '/')):
        report_file_path = report_file_path + os.sep
    return(client_id, client_secret, report_name, report_file_path, search_domain, search_user, domain_controller, ldap_port,entra_client_id, entra_tenant_id, entra_client_secret, show_sse_menu,list_all_machines)

def menu():
    print(f"{bcolors.OKGREEN}\nSophos Central Unprotected Machines{bcolors.ENDC}\n\n"
          "Choose your directory type\n\n"
          "1) On Premise (Domain Controller)\n"
          "2) Entra\n"
          "Q) Quit")
    choice = input(f"{bcolors.OKBLUE}Please select option:{bcolors.ENDC}")
    if choice == '1':
        cloud_directory = 0
        return cloud_directory
    if choice == '2':
        cloud_directory = 1
        return cloud_directory
    if choice == 'Q' or 'q':
        quit()
    else:
        menu()

client_id, client_secret, report_name, report_file_path, search_domain, search_user, domain_controller, ldap_port, entra_client_id, entra_tenant_id, entra_client_secret, show_sse_menu, list_all_machines = read_config()
token_url = 'https://id.sophos.com/api/v2/oauth2/token'
headers = get_bearer_token(client_id, client_secret, token_url)
organization_id, organization_header, organization_type, region_url = get_whoami()

cloud_directory = menu()

# Get machines from Sophos Central
if organization_type != "tenant":
    print(f"{bcolors.OKCYAN}Sophos Central is a {organization_type}{bcolors.ENDC}")
    get_all_sub_estates()
    for sub_etates_in_list in range(len(sub_estate_list)):
        sub_estate = sub_estate_list[sub_etates_in_list]
        get_all_computers(sub_estate['id'],
                          f"{'https://api-'}{sub_estate['dataRegion']}{'.central.sophos.com/endpoint/v1'}",
                          sub_estate['showAs'])
else:
    print(f"{bcolors.OKCYAN}Sophos Central is a {organization_type}{bcolors.ENDC}")
    # Removes sub estate name from report if the console is a single tenant
    get_all_computers(organization_id,
                      f"{region_url}{'/endpoint/v1'}",
                      organization_type)

set_of_machines_in_central = set(list_of_machines_in_central)
number_of_machines_in_central = len(list_of_machines_in_central)

if cloud_directory == 0:
    print(f"{bcolors.OKCYAN}Using On Premise Directory{bcolors.ENDC}")
    search_user_password = getpass.getpass(prompt='LDAP Password: ', stream=None)
    # get list of ad_computers
    machines_in_directory = get_ad_computers(search_domain,search_user,search_user_password,domain_controller, ldap_port)
    # Compare AD computers to Central machines
    number_of_machines_in_ad, number_of_machines_in_central_and_ad = compare_central_to_directory(machines_in_directory)
    # Compare last AD logon to Central last seen time to see if any rebuilds have missing installs
    compare_last_ad_logon_to_last_central_time(list_of_computers_in_ad,list_of_machines_in_central_with_days)
else:
    print(f"{bcolors.OKCYAN}Using Entra Directory. Please wait while the data is downloaded.{bcolors.ENDC}")
    # Used for Entra authentication
    try:
        from msal import ConfidentialClientApplication
        print(f"{bcolors.OKGREEN}MSAL is installed and imported.{bcolors.ENDC}")
    except ImportError:
        print(f"{bcolors.FAIL}MSAL is not installed. Please refer to the guide.{bcolors.ENDC}")
        menu()
    entra_access_token = get_entra_access_token(entra_tenant_id, entra_client_id, entra_client_secret)
    entra_devices = get_all_entra_devices(entra_access_token,list_all_machines)
    number_of_machines_in_ad, number_of_machines_in_central_and_ad = compare_central_to_entra(entra_devices)
    compare_last_ad_logon_to_last_central_time(list_of_computers_in_ad,list_of_machines_in_central_with_days)
    print()

unprotected_percentage = int((number_of_machines_in_central_and_ad / number_of_machines_in_ad) *100)

print('\n' + 'Number of machines not protected/suspicious:', len(list_of_ad_computers_not_in_central))
print('Number of machines in Directory', number_of_machines_in_ad)
print('Number of machines in Central', number_of_machines_in_central)
print('Number of machines in Central and Directory', number_of_machines_in_central_and_ad)
print('Percentage Protected is', unprotected_percentage,'%')
# Sort the machines in order. Recently online first
list_of_ad_computers_not_in_central.sort(key=lambda item: item.get("LastSeen"))
print_report(cloud_directory)
print_html_report(cloud_directory)
