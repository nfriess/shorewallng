# Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors. Modified for shorewallng since 2026.
# shorewallng -- /usr/share/shorewallng/Macros/macro.SIP
#
# This macro handles SIP traffic.
# It allows 5060/udp, with the sip conntrack helper when helpers are
# attached explicitly, 5060/tcp, and 5061/tcp, SIP over TLS (SIPS).
# The tcp rules have no explicit helper: the sip helper can only be
# attached to udp here, and it cannot inspect encrypted signalling.
#
###############################################################################
#ACTION	SOURCE	DEST	PROTO	DPORT	SPORT	ORIGDEST	RATE	USER

?if ( __CT_TARGET && ! $AUTOHELPERS && __SIP_HELPER  )
 PARAM	-	-	udp	5060 { helper=sip }
?else
 PARAM	-	-	udp	5060
?endif
PARAM	-	-	tcp	5060
PARAM	-	-	tcp	5061
