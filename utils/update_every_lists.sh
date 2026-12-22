#!/usr/bin/env bash

cd "$(dirname "${0}")" || exit 1

RETVAL=0

check_rv() {
	if [[ ${1} -ne 0 ]]; then
		echo -e "\033[1;31mERROR: Last script returned ${1}!\033[0m"
		echo "::error title=Script Failure::Return value ${1}."
	fi
	RETVAL=$(( RETVAL + ${1} ))
}

./akamai_ip_addresses_download.sh
check_rv $?
./aws_ip_addresses_download.sh
check_rv $?
./azure_ip_addresses_download.sh
check_rv $?
./cachefly_ip_addresses_download.sh
check_rv $?
./cloudflare_ip_addresses_download.sh
check_rv $?
./ethereum_ip_addresses_download.sh
check_rv $?
./microsoft_ip_addresses_download.sh
check_rv $?
./tor_ip_addresses_download.sh
check_rv $?
./zoom_ip_addresses_download.sh
check_rv $?
./google_cloud_ip_addresses_download.sh
check_rv $?
./google_ip_addresses_download.sh
check_rv $?
./icloud_private_relay_ip_addresses_download.sh
check_rv $?
./crawlers_ip_addresses_download.sh
check_rv $?
./nordvpn_ip_addresses_download.sh
check_rv $?
./surfshark_ip_addresses_download.sh
check_rv $?
./digitalocean_ip_addresses_download.sh
check_rv $?
./tor_exit_nodes_ip_addresses_download.sh
check_rv $?
./github_ip_addresses_download.sh
check_rv $?
./github_domains_download.sh
check_rv $?

./asn_update.sh
check_rv $?

./gambling_sites_download.sh
check_rv $?
./malicious_sites_download.sh
check_rv $?
./mullvad_ip_addresses_download.sh
check_rv $?
./public_suffix_list_download.sh
check_rv $?

./microsoft_domains_download.sh
check_rv $?
./aws_domains_download.sh
check_rv $?

# Domain https://minerstat.com/mining-pool-whitelist.txt is no more directly available
#TODO
#./crypto_mining_lists_download.sh
#RETVAL=$(( RETVAL + $? ))

[[ ${RETVAL} -ne 0 ]] && printf '%s: %s\n' "${0}" "${RETVAL} script(s) failed"
exit ${RETVAL}
