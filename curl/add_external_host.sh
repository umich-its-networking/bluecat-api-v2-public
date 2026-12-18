#!/bin/bash
# add_external_host.sh

# check environment variables
if [ "X" = "X$BLUECAT_USERNAME" ]; then
  echo "needs BLUECAT_USERNAME, BLUECAT_PASSWORD, BLUECAT_SERVER, BLUECAT_VIEW, and BLUECAT_CONFIGURATION to be set in the environment"
  exit 1
fi

# get auth
# reads user and pw from environment variables
x=$(curl $BLUECAT_CURL_OPTIONS -sS -X POST -H "Content-Type: application/json" -d '{"username": "'$BLUECAT_USERNAME'","password": "'$BLUECAT_PASSWORD'"}' https://$BLUECAT_SERVER/api/v2/sessions)
basicauth=$(echo $x | jq .basicAuthenticationCredentials | tr -d '"')

# find the special zone for external hosts
url1='https://'"$BLUECAT_SERVER"
url2='/api/v2/zones?filter=type:eq("ExternalHostsZone") and view.name:eq("'"$BLUECAT_VIEW"'") and configuration.name:eq("'"$BLUECAT_CONFIGURATION"'")&fields=id'
url2encoded=$(echo "$url2" | sed -e 's/:/%3A/g' -e 's/(/%28/g' -e 's/)/%29/g' -e 's/"/%27/g' -e 's/ /%20/g')
x=$(curl $BLUECAT_CURL_OPTIONS -sS -X 'GET' \
  "$url1$url2encoded" \
  -H 'accept: application/hal+json' \
  -H 'Authorization: Basic '$basicauth \
  -H 'Content-Type: application/hal+json' \
)
#echo $x
ext_zone_id=$(echo $x | jq .data.[0].id | tr -d '"')
if [ "$ext_zone_id" = "null" ]; then
  echo "Failed to find ExternalHostsZone for view $BLUECAT_VIEW and configuration $BLUECAT_CONFIGURATION"
  exit 1
fi
#echo $id

add_external_host() { 
# create External Host record
x=$(curl $BLUECAT_CURL_OPTIONS -sS -X 'POST' \
  'https://'"$BLUECAT_SERVER"'/api/v2/zones/'$ext_zone_id'/resourceRecords' \
  -H 'accept: application/hal+json' \
  -H 'Authorization: Basic '$basicauth \
  -H 'Content-Type: application/hal+json' \
  -d '{
  "type": "ExternalHostRecord",
  "name": "'"$1"'"
}')
id=$(echo $x | jq .id | tr -d '"')
if [ "$id" = "null" ]; then
  echo "Failed to create External Host record '$1' for view $BLUECAT_VIEW and configuration $BLUECAT_CONFIGURATION"
  echo "$x"
  exit 1
fi
type=$(echo "$x" | jq .type | tr -d '"')
name=$(echo "$x" | jq .name | tr -d '"')
echo "Created $type '$name' with id $id"
}

# check for hostname argument
if [ "X" = "X$1" ]; then
  echo "no hostname argument provided, reading hostnames from stdin"
  while read line
  do
    add_external_host "$line"
  done
else
  add_external_host "$1"
fi

