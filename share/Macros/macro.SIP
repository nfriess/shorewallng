# Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors. Modified for shorewallng since 2026.
# shorewallng -- /usr/share/shorewallng/Macros/macro.SIP
#
# This macro handles SIP traffic.
#
###############################################################################
#ACTION	SOURCE	DEST	PROTO	DPORT	SPORT	ORIGDEST	RATE	USER

?if ( __CT_TARGET && ! $AUTOHELPERS && __SIP_HELPER  )
 PARAM	-	-	udp	5060 { helper=sip }
?else
 PARAM	-	-	udp	5060
?endif
