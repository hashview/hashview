"""Hashcat hash-mode metadata (generated from `hashcat --help` and
`hashcat --example-hashes`, hashcat v6.2.6). Excludes LM (mode 3000).

Provides the (value, label) choice lists used by
hashview.jobs.forms.JobsNewHashFileForm and a conservative per-mode validation
spec table used by hashview.utils.utils.validate_hash_only_hashfile. Specs:
  ('hex', N)        -> exactly N hex characters
  ('hexsalt', N)    -> N hex characters, a colon, then a (lenient) salt
  ('prefix', tag)   -> must start with the literal magic tag (e.g. '$krb5tgs$')
  ('prefixes', tags)-> must start with one of several literal magic tags (e.g. PKZIP's
                      '$pkzip$'/'$pkzip2$', both of which hashcat accepts)
  ('litprefix', t)  -> must start with the literal uppercase token (e.g. 'SCRYPT')
Only fixed-shape parts are constrained, so legitimate hashes are not rejected.

Also provides HASH_CASE_RULES, the per-mode case normalisation applied at import
by hashview.utils.utils.normalize_hash_case -- see the comment above the table.
"""

CUSTOM_HASH_TYPE = 'custom'   # sentinel select value for a manually-entered mode; never persisted to the DB

HASH_TYPE_CHOICES = [
    ('', '------SELECT------'),
    ('0', '(0) MD5'),
    ('1', '(1) Low'),
    ('2', '(2) Default'),
    ('3', '(3) High'),
    ('4', '(4) Nightmare'),
    ('10', '(10) md5($pass.$salt)'),
    ('11', '(11) Joomla < 2.5.18'),
    ('12', '(12) PostgreSQL'),
    ('20', '(20) md5($salt.$pass)'),
    ('21', '(21) osCommerce, xt:Commerce'),
    ('22', '(22) Juniper NetScreen/SSG (ScreenOS)'),
    ('23', '(23) Skype'),
    ('24', '(24) SolarWinds Serv-U'),
    ('30', '(30) md5(utf16le($pass).$salt)'),
    ('40', '(40) md5($salt.utf16le($pass))'),
    ('50', '(50) HMAC-MD5 (key = $pass)'),
    ('60', '(60) HMAC-MD5 (key = $salt)'),
    ('70', '(70) md5(utf16le($pass))'),
    ('100', '(100) SHA1'),
    ('101', '(101) nsldap, SHA-1(Base64), Netscape LDAP SHA'),
    ('110', '(110) sha1($pass.$salt)'),
    ('111', '(111) nsldaps, SSHA-1(Base64), Netscape LDAP SSHA'),
    ('112', '(112) Oracle S: Type (Oracle 11+)'),
    ('120', '(120) sha1($salt.$pass)'),
    ('121', '(121) SMF (Simple Machines Forum) > v1.1'),
    ('122', '(122) macOS v10.4, macOS v10.5, macOS v10.6'),
    ('124', '(124) Django (SHA-1)'),
    ('125', '(125) ArubaOS'),
    ('130', '(130) sha1(utf16le($pass).$salt)'),
    ('131', '(131) MSSQL (2000)'),
    ('132', '(132) MSSQL (2005)'),
    ('133', '(133) PeopleSoft'),
    ('140', '(140) sha1($salt.utf16le($pass))'),
    ('141', '(141) Episerver 6.x < .NET 4'),
    ('150', '(150) HMAC-SHA1 (key = $pass)'),
    ('160', '(160) HMAC-SHA1 (key = $salt)'),
    ('170', '(170) sha1(utf16le($pass))'),
    ('200', '(200) MySQL323'),
    ('300', '(300) MySQL4.1/MySQL5'),
    ('400', '(400) phpass'),
    ('500', '(500) md5crypt, MD5 (Unix), Cisco-IOS $1$ (MD5)'),
    ('501', '(501) Juniper IVE'),
    ('600', '(600) BLAKE2b-512'),
    ('610', '(610) BLAKE2b-512($pass.$salt)'),
    ('620', '(620) BLAKE2b-512($salt.$pass)'),
    ('900', '(900) MD4'),
    ('1000', '(1000) NTLM'),
    ('1100', '(1100) Domain Cached Credentials (DCC), MS Cache'),
    ('1300', '(1300) SHA2-224'),
    ('1400', '(1400) SHA2-256'),
    ('1410', '(1410) sha256($pass.$salt)'),
    ('1411', '(1411) SSHA-256(Base64), LDAP {SSHA256}'),
    ('1420', '(1420) sha256($salt.$pass)'),
    ('1421', '(1421) hMailServer'),
    ('1430', '(1430) sha256(utf16le($pass).$salt)'),
    ('1440', '(1440) sha256($salt.utf16le($pass))'),
    ('1441', '(1441) Episerver 6.x >= .NET 4'),
    ('1450', '(1450) HMAC-SHA256 (key = $pass)'),
    ('1460', '(1460) HMAC-SHA256 (key = $salt)'),
    ('1470', '(1470) sha256(utf16le($pass))'),
    ('1500', '(1500) descrypt, DES (Unix), Traditional DES'),
    ('1600', '(1600) Apache $apr1$ MD5, md5apr1, MD5 (APR)'),
    ('1700', '(1700) SHA2-512'),
    ('1710', '(1710) sha512($pass.$salt)'),
    ('1711', '(1711) SSHA-512(Base64), LDAP {SSHA512}'),
    ('1720', '(1720) sha512($salt.$pass)'),
    ('1722', '(1722) macOS v10.7'),
    ('1730', '(1730) sha512(utf16le($pass).$salt)'),
    ('1731', '(1731) MSSQL (2012, 2014)'),
    ('1740', '(1740) sha512($salt.utf16le($pass))'),
    ('1750', '(1750) HMAC-SHA512 (key = $pass)'),
    ('1760', '(1760) HMAC-SHA512 (key = $salt)'),
    ('1770', '(1770) sha512(utf16le($pass))'),
    ('1800', '(1800) sha512crypt $6$, SHA512 (Unix)'),
    ('2000', '(2000) STDOUT'),
    ('2100', '(2100) Domain Cached Credentials 2 (DCC2), MS Cache 2'),
    ('2400', '(2400) Cisco-PIX MD5'),
    ('2410', '(2410) Cisco-ASA MD5'),
    ('2500', '(2500) WPA-EAPOL-PBKDF2'),
    ('2501', '(2501) WPA-EAPOL-PMK'),
    ('2600', '(2600) md5(md5($pass))'),
    ('2611', '(2611) vBulletin < v3.8.5'),
    ('2612', '(2612) PHPS'),
    ('2711', '(2711) vBulletin >= v3.8.5'),
    ('2811', '(2811) MyBB 1.2+, IPB2+ (Invision Power Board)'),
    ('3100', '(3100) Oracle H: Type (Oracle 7+)'),
    ('3200', '(3200) bcrypt $2*$, Blowfish (Unix)'),
    ('3500', '(3500) md5(md5(md5($pass)))'),
    ('3710', '(3710) md5($salt.md5($pass))'),
    ('3711', '(3711) MediaWiki B type'),
    ('3800', '(3800) md5($salt.$pass.$salt)'),
    ('3910', '(3910) md5(md5($pass).md5($salt))'),
    ('4010', '(4010) md5($salt.md5($salt.$pass))'),
    ('4110', '(4110) md5($salt.md5($pass.$salt))'),
    ('4300', '(4300) md5(strtoupper(md5($pass)))'),
    ('4400', '(4400) md5(sha1($pass))'),
    ('4410', '(4410) md5(sha1($pass).$salt)'),
    ('4500', '(4500) sha1(sha1($pass))'),
    ('4510', '(4510) sha1(sha1($pass).$salt)'),
    ('4520', '(4520) sha1($salt.sha1($pass))'),
    ('4521', '(4521) Redmine'),
    ('4522', '(4522) PunBB'),
    ('4700', '(4700) sha1(md5($pass))'),
    ('4710', '(4710) sha1(md5($pass).$salt)'),
    ('4711', '(4711) Huawei sha1(md5($pass).$salt)'),
    ('4800', '(4800) iSCSI CHAP authentication, MD5(CHAP)'),
    ('4900', '(4900) sha1($salt.$pass.$salt)'),
    ('5000', '(5000) sha1(sha1($salt.$pass.$salt))'),
    ('5100', '(5100) Half MD5'),
    ('5200', '(5200) Password Safe v3'),
    ('5300', '(5300) IKE-PSK MD5'),
    ('5400', '(5400) IKE-PSK SHA1'),
    ('5500', '(5500) NetNTLMv1 / NetNTLMv1+ESS'),
    ('5600', '(5600) NetNTLMv2'),
    ('5700', '(5700) Cisco-IOS type 4 (SHA256)'),
    ('5800', '(5800) Samsung Android Password/PIN'),
    ('6000', '(6000) RIPEMD-160'),
    ('6100', '(6100) Whirlpool'),
    ('6211', '(6211) TrueCrypt RIPEMD160 + XTS 512 bit (legacy)'),
    ('6212', '(6212) TrueCrypt RIPEMD160 + XTS 1024 bit (legacy)'),
    ('6213', '(6213) TrueCrypt RIPEMD160 + XTS 1536 bit (legacy)'),
    ('6221', '(6221) TrueCrypt SHA512 + XTS 512 bit (legacy)'),
    ('6222', '(6222) TrueCrypt SHA512 + XTS 1024 bit (legacy)'),
    ('6223', '(6223) TrueCrypt SHA512 + XTS 1536 bit (legacy)'),
    ('6231', '(6231) TrueCrypt Whirlpool + XTS 512 bit (legacy)'),
    ('6232', '(6232) TrueCrypt Whirlpool + XTS 1024 bit (legacy)'),
    ('6233', '(6233) TrueCrypt Whirlpool + XTS 1536 bit (legacy)'),
    ('6241', '(6241) TrueCrypt RIPEMD160 + XTS 512 bit + boot-mode (legacy)'),
    ('6242', '(6242) TrueCrypt RIPEMD160 + XTS 1024 bit + boot-mode (legacy)'),
    ('6243', '(6243) TrueCrypt RIPEMD160 + XTS 1536 bit + boot-mode (legacy)'),
    ('6300', '(6300) AIX {smd5}'),
    ('6400', '(6400) AIX {ssha256}'),
    ('6500', '(6500) AIX {ssha512}'),
    ('6600', '(6600) 1Password, agilekeychain'),
    ('6700', '(6700) AIX {ssha1}'),
    ('6800', '(6800) LastPass + LastPass sniffed'),
    ('6900', '(6900) GOST R 34.11-94'),
    ('7000', '(7000) FortiGate (FortiOS)'),
    ('7100', '(7100) macOS v10.8+ (PBKDF2-SHA512)'),
    ('7200', '(7200) GRUB 2'),
    ('7300', '(7300) IPMI2 RAKP HMAC-SHA1'),
    ('7400', '(7400) sha256crypt $5$, SHA256 (Unix)'),
    ('7401', '(7401) MySQL $A$ (sha256crypt)'),
    ('7500', '(7500) Kerberos 5, etype 23, AS-REQ Pre-Auth'),
    ('7700', '(7700) SAP CODVN B (BCODE)'),
    ('7701', '(7701) SAP CODVN B (BCODE) from RFC_READ_TABLE'),
    ('7800', '(7800) SAP CODVN F/G (PASSCODE)'),
    ('7801', '(7801) SAP CODVN F/G (PASSCODE) from RFC_READ_TABLE'),
    ('7900', '(7900) Drupal7'),
    ('8000', '(8000) Sybase ASE'),
    ('8100', '(8100) Citrix NetScaler (SHA1)'),
    ('8200', '(8200) 1Password, cloudkeychain'),
    ('8300', '(8300) DNSSEC (NSEC3)'),
    ('8400', '(8400) WBB3 (Woltlab Burning Board)'),
    ('8500', '(8500) RACF'),
    ('8600', '(8600) Lotus Notes/Domino 5'),
    ('8700', '(8700) Lotus Notes/Domino 6'),
    ('8800', '(8800) Android FDE <= 4.3'),
    ('8900', '(8900) scrypt'),
    ('9000', '(9000) Password Safe v2'),
    ('9100', '(9100) Lotus Notes/Domino 8'),
    ('9200', '(9200) Cisco-IOS $8$ (PBKDF2-SHA256)'),
    ('9300', '(9300) Cisco-IOS $9$ (scrypt)'),
    ('9400', '(9400) MS Office 2007'),
    ('9500', '(9500) MS Office 2010'),
    ('9600', '(9600) MS Office 2013'),
    ('9700', '(9700) MS Office <= 2003 $0/$1, MD5 + RC4'),
    ('9710', '(9710) MS Office <= 2003 $0/$1, MD5 + RC4, collider #1'),
    ('9720', '(9720) MS Office <= 2003 $0/$1, MD5 + RC4, collider #2'),
    ('9800', '(9800) MS Office <= 2003 $3/$4, SHA1 + RC4'),
    ('9810', '(9810) MS Office <= 2003 $3, SHA1 + RC4, collider #1'),
    ('9820', '(9820) MS Office <= 2003 $3, SHA1 + RC4, collider #2'),
    ('9900', '(9900) Radmin2'),
    ('10000', '(10000) Django (PBKDF2-SHA256)'),
    ('10100', '(10100) SipHash'),
    ('10200', '(10200) CRAM-MD5'),
    ('10300', '(10300) SAP CODVN H (PWDSALTEDHASH) iSSHA-1'),
    ('10400', '(10400) PDF 1.1 - 1.3 (Acrobat 2 - 4)'),
    ('10410', '(10410) PDF 1.1 - 1.3 (Acrobat 2 - 4), collider #1'),
    ('10420', '(10420) PDF 1.1 - 1.3 (Acrobat 2 - 4), collider #2'),
    ('10500', '(10500) PDF 1.4 - 1.6 (Acrobat 5 - 8)'),
    ('10600', '(10600) PDF 1.7 Level 3 (Acrobat 9)'),
    ('10700', '(10700) PDF 1.7 Level 8 (Acrobat 10 - 11)'),
    ('10800', '(10800) SHA2-384'),
    ('10810', '(10810) sha384($pass.$salt)'),
    ('10820', '(10820) sha384($salt.$pass)'),
    ('10830', '(10830) sha384(utf16le($pass).$salt)'),
    ('10840', '(10840) sha384($salt.utf16le($pass))'),
    ('10870', '(10870) sha384(utf16le($pass))'),
    ('10900', '(10900) PBKDF2-HMAC-SHA256'),
    ('10901', '(10901) RedHat 389-DS LDAP (PBKDF2-HMAC-SHA256)'),
    ('11000', '(11000) PrestaShop'),
    ('11100', '(11100) PostgreSQL CRAM (MD5)'),
    ('11200', '(11200) MySQL CRAM (SHA1)'),
    ('11300', '(11300) Bitcoin/Litecoin wallet.dat'),
    ('11400', '(11400) SIP digest authentication (MD5)'),
    ('11500', '(11500) CRC32'),
    ('11600', '(11600) 7-Zip'),
    ('11700', '(11700) GOST R 34.11-2012 (Streebog) 256-bit, big-endian'),
    ('11750', '(11750) HMAC-Streebog-256 (key = $pass), big-endian'),
    ('11760', '(11760) HMAC-Streebog-256 (key = $salt), big-endian'),
    ('11800', '(11800) GOST R 34.11-2012 (Streebog) 512-bit, big-endian'),
    ('11850', '(11850) HMAC-Streebog-512 (key = $pass), big-endian'),
    ('11860', '(11860) HMAC-Streebog-512 (key = $salt), big-endian'),
    ('11900', '(11900) PBKDF2-HMAC-MD5'),
    ('12000', '(12000) PBKDF2-HMAC-SHA1'),
    ('12001', '(12001) Atlassian (PBKDF2-HMAC-SHA1)'),
    ('12100', '(12100) PBKDF2-HMAC-SHA512'),
    ('12200', '(12200) eCryptfs'),
    ('12300', '(12300) Oracle T: Type (Oracle 12+)'),
    ('12400', '(12400) BSDi Crypt, Extended DES'),
    ('12500', '(12500) RAR3-hp'),
    ('12600', '(12600) ColdFusion 10+'),
    ('12700', '(12700) Blockchain, My Wallet'),
    ('12800', '(12800) MS-AzureSync PBKDF2-HMAC-SHA256'),
    ('12900', '(12900) Android FDE (Samsung DEK)'),
    ('13000', '(13000) RAR5'),
    ('13100', '(13100) Kerberos 5, etype 23, TGS-REP'),
    ('13200', '(13200) AxCrypt 1'),
    ('13300', '(13300) AxCrypt 1 in-memory SHA1'),
    ('13400', '(13400) KeePass 1 (AES/Twofish) and KeePass 2 (AES)'),
    ('13500', '(13500) PeopleSoft PS_TOKEN'),
    ('13600', '(13600) WinZip'),
    ('13711', '(13711) VeraCrypt RIPEMD160 + XTS 512 bit (legacy)'),
    ('13712', '(13712) VeraCrypt RIPEMD160 + XTS 1024 bit (legacy)'),
    ('13713', '(13713) VeraCrypt RIPEMD160 + XTS 1536 bit (legacy)'),
    ('13721', '(13721) VeraCrypt SHA512 + XTS 512 bit (legacy)'),
    ('13722', '(13722) VeraCrypt SHA512 + XTS 1024 bit (legacy)'),
    ('13723', '(13723) VeraCrypt SHA512 + XTS 1536 bit (legacy)'),
    ('13731', '(13731) VeraCrypt Whirlpool + XTS 512 bit (legacy)'),
    ('13732', '(13732) VeraCrypt Whirlpool + XTS 1024 bit (legacy)'),
    ('13733', '(13733) VeraCrypt Whirlpool + XTS 1536 bit (legacy)'),
    ('13741', '(13741) VeraCrypt RIPEMD160 + XTS 512 bit + boot-mode (legacy)'),
    ('13742', '(13742) VeraCrypt RIPEMD160 + XTS 1024 bit + boot-mode (legacy)'),
    ('13743', '(13743) VeraCrypt RIPEMD160 + XTS 1536 bit + boot-mode (legacy)'),
    ('13751', '(13751) VeraCrypt SHA256 + XTS 512 bit (legacy)'),
    ('13752', '(13752) VeraCrypt SHA256 + XTS 1024 bit (legacy)'),
    ('13753', '(13753) VeraCrypt SHA256 + XTS 1536 bit (legacy)'),
    ('13761', '(13761) VeraCrypt SHA256 + XTS 512 bit + boot-mode (legacy)'),
    ('13762', '(13762) VeraCrypt SHA256 + XTS 1024 bit + boot-mode (legacy)'),
    ('13763', '(13763) VeraCrypt SHA256 + XTS 1536 bit + boot-mode (legacy)'),
    ('13771', '(13771) VeraCrypt Streebog-512 + XTS 512 bit (legacy)'),
    ('13772', '(13772) VeraCrypt Streebog-512 + XTS 1024 bit (legacy)'),
    ('13773', '(13773) VeraCrypt Streebog-512 + XTS 1536 bit (legacy)'),
    ('13781', '(13781) VeraCrypt Streebog-512 + XTS 512 bit + boot-mode (legacy)'),
    ('13782', '(13782) VeraCrypt Streebog-512 + XTS 1024 bit + boot-mode (legacy)'),
    ('13783', '(13783) VeraCrypt Streebog-512 + XTS 1536 bit + boot-mode (legacy)'),
    ('13800', '(13800) Windows Phone 8+ PIN/password'),
    ('13900', '(13900) OpenCart'),
    ('14000', '(14000) DES (PT = $salt, key = $pass)'),
    ('14100', '(14100) 3DES (PT = $salt, key = $pass)'),
    ('14400', '(14400) sha1(CX)'),
    ('14500', '(14500) Linux Kernel Crypto API (2.4)'),
    ('14600', '(14600) LUKS v1 (legacy)'),
    ('14700', '(14700) iTunes backup < 10.0'),
    ('14800', '(14800) iTunes backup >= 10.0'),
    ('14900', '(14900) Skip32 (PT = $salt, key = $pass)'),
    ('15000', '(15000) FileZilla Server >= 0.9.55'),
    ('15100', '(15100) Juniper/NetBSD sha1crypt'),
    ('15200', '(15200) Blockchain, My Wallet, V2'),
    ('15300', '(15300) DPAPI masterkey file v1 (context 1 and 2)'),
    ('15310', '(15310) DPAPI masterkey file v1 (context 3)'),
    ('15400', '(15400) ChaCha20'),
    ('15500', '(15500) JKS Java Key Store Private Keys (SHA1)'),
    ('15600', '(15600) Ethereum Wallet, PBKDF2-HMAC-SHA256'),
    ('15700', '(15700) Ethereum Wallet, SCRYPT'),
    ('15900', '(15900) DPAPI masterkey file v2 (context 1 and 2)'),
    ('15910', '(15910) DPAPI masterkey file v2 (context 3)'),
    ('16000', '(16000) Tripcode'),
    ('16100', '(16100) TACACS+'),
    ('16200', '(16200) Apple Secure Notes'),
    ('16300', '(16300) Ethereum Pre-Sale Wallet, PBKDF2-HMAC-SHA256'),
    ('16400', '(16400) CRAM-MD5 Dovecot'),
    ('16500', '(16500) JWT (JSON Web Token)'),
    ('16600', '(16600) Electrum Wallet (Salt-Type 1-3)'),
    ('16700', '(16700) FileVault 2'),
    ('16800', '(16800) WPA-PMKID-PBKDF2'),
    ('16801', '(16801) WPA-PMKID-PMK'),
    ('16900', '(16900) Ansible Vault'),
    ('17010', '(17010) GPG (AES-128/AES-256 (SHA-1($pass)))'),
    ('17200', '(17200) PKZIP (Compressed)'),
    ('17210', '(17210) PKZIP (Uncompressed)'),
    ('17220', '(17220) PKZIP (Compressed Multi-File)'),
    ('17225', '(17225) PKZIP (Mixed Multi-File)'),
    ('17230', '(17230) PKZIP (Mixed Multi-File Checksum-Only)'),
    ('17300', '(17300) SHA3-224'),
    ('17400', '(17400) SHA3-256'),
    ('17500', '(17500) SHA3-384'),
    ('17600', '(17600) SHA3-512'),
    ('17700', '(17700) Keccak-224'),
    ('17800', '(17800) Keccak-256'),
    ('17900', '(17900) Keccak-384'),
    ('18000', '(18000) Keccak-512'),
    ('18100', '(18100) TOTP (HMAC-SHA1)'),
    ('18200', '(18200) Kerberos 5, etype 23, AS-REP'),
    ('18300', '(18300) Apple File System (APFS)'),
    ('18400', '(18400) Open Document Format (ODF) 1.2 (SHA-256, AES)'),
    ('18500', '(18500) sha1(md5(md5($pass)))'),
    ('18600', '(18600) Open Document Format (ODF) 1.1 (SHA-1, Blowfish)'),
    ('18700', '(18700) Java Object hashCode()'),
    ('18800', '(18800) Blockchain, My Wallet, Second Password (SHA256)'),
    ('18900', '(18900) Android Backup'),
    ('19000', '(19000) QNX /etc/shadow (MD5)'),
    ('19100', '(19100) QNX /etc/shadow (SHA256)'),
    ('19200', '(19200) QNX /etc/shadow (SHA512)'),
    ('19300', '(19300) sha1($salt1.$pass.$salt2)'),
    ('19500', '(19500) Ruby on Rails Restful-Authentication'),
    ('19600', '(19600) Kerberos 5, etype 17, TGS-REP'),
    ('19700', '(19700) Kerberos 5, etype 18, TGS-REP'),
    ('19800', '(19800) Kerberos 5, etype 17, Pre-Auth'),
    ('19900', '(19900) Kerberos 5, etype 18, Pre-Auth'),
    ('20011', '(20011) DiskCryptor SHA512 + XTS 512 bit'),
    ('20012', '(20012) DiskCryptor SHA512 + XTS 1024 bit'),
    ('20013', '(20013) DiskCryptor SHA512 + XTS 1536 bit'),
    ('20200', '(20200) Python passlib pbkdf2-sha512'),
    ('20300', '(20300) Python passlib pbkdf2-sha256'),
    ('20400', '(20400) Python passlib pbkdf2-sha1'),
    ('20500', '(20500) PKZIP Master Key'),
    ('20510', '(20510) PKZIP Master Key (6 byte optimization)'),
    ('20600', '(20600) Oracle Transportation Management (SHA256)'),
    ('20710', '(20710) sha256(sha256($pass).$salt)'),
    ('20711', '(20711) AuthMe sha256'),
    ('20720', '(20720) sha256($salt.sha256($pass))'),
    ('20800', '(20800) sha256(md5($pass))'),
    ('20900', '(20900) md5(sha1($pass).md5($pass).sha1($pass))'),
    ('21000', '(21000) BitShares v0.x - sha512(sha512_bin(pass))'),
    ('21100', '(21100) sha1(md5($pass.$salt))'),
    ('21200', '(21200) md5(sha1($salt).md5($pass))'),
    ('21300', '(21300) md5($salt.sha1($salt.$pass))'),
    ('21400', '(21400) sha256(sha256_bin($pass))'),
    ('21420', '(21420) sha256($salt.sha256_bin($pass))'),
    ('21500', '(21500) SolarWinds Orion'),
    ('21501', '(21501) SolarWinds Orion v2'),
    ('21600', '(21600) Web2py pbkdf2-sha512'),
    ('21700', '(21700) Electrum Wallet (Salt-Type 4)'),
    ('21800', '(21800) Electrum Wallet (Salt-Type 5)'),
    ('22000', '(22000) WPA-PBKDF2-PMKID+EAPOL'),
    ('22001', '(22001) WPA-PMK-PMKID+EAPOL'),
    ('22100', '(22100) BitLocker'),
    ('22200', '(22200) Citrix NetScaler (SHA512)'),
    ('22300', '(22300) sha256($salt.$pass.$salt)'),
    ('22301', '(22301) Telegram Mobile App Passcode (SHA256)'),
    ('22400', '(22400) AES Crypt (SHA256)'),
    ('22500', '(22500) MultiBit Classic .key (MD5)'),
    ('22600', '(22600) Telegram Desktop < v2.1.14 (PBKDF2-HMAC-SHA1)'),
    ('22700', '(22700) MultiBit HD (scrypt)'),
    ('22911', '(22911) RSA/DSA/EC/OpenSSH Private Keys ($0$)'),
    ('22921', '(22921) RSA/DSA/EC/OpenSSH Private Keys ($6$)'),
    ('22931', '(22931) RSA/DSA/EC/OpenSSH Private Keys ($1, $3$)'),
    ('22941', '(22941) RSA/DSA/EC/OpenSSH Private Keys ($4$)'),
    ('22951', '(22951) RSA/DSA/EC/OpenSSH Private Keys ($5$)'),
    ('23001', '(23001) SecureZIP AES-128'),
    ('23002', '(23002) SecureZIP AES-192'),
    ('23003', '(23003) SecureZIP AES-256'),
    ('23100', '(23100) Apple Keychain'),
    ('23200', '(23200) XMPP SCRAM PBKDF2-SHA1'),
    ('23300', '(23300) Apple iWork'),
    ('23400', '(23400) Bitwarden'),
    ('23500', '(23500) AxCrypt 2 AES-128'),
    ('23600', '(23600) AxCrypt 2 AES-256'),
    ('23700', '(23700) RAR3-p (Uncompressed)'),
    ('23800', '(23800) RAR3-p (Compressed)'),
    ('23900', '(23900) BestCrypt v3 Volume Encryption'),
    ('24100', '(24100) MongoDB ServerKey SCRAM-SHA-1'),
    ('24200', '(24200) MongoDB ServerKey SCRAM-SHA-256'),
    ('24300', '(24300) sha1($salt.sha1($pass.$salt))'),
    ('24410', '(24410) PKCS#8 Private Keys (PBKDF2-HMAC-SHA1 + 3DES/AES)'),
    ('24420', '(24420) PKCS#8 Private Keys (PBKDF2-HMAC-SHA256 + 3DES/AES)'),
    ('24500', '(24500) Telegram Desktop >= v2.1.14 (PBKDF2-HMAC-SHA512)'),
    ('24600', '(24600) SQLCipher'),
    ('24700', '(24700) Stuffit5'),
    ('24800', '(24800) Umbraco HMAC-SHA1'),
    ('24900', '(24900) Dahua Authentication MD5'),
    ('25000', '(25000) SNMPv3 HMAC-MD5-96/HMAC-SHA1-96'),
    ('25100', '(25100) SNMPv3 HMAC-MD5-96'),
    ('25200', '(25200) SNMPv3 HMAC-SHA1-96'),
    ('25300', '(25300) MS Office 2016 - SheetProtection'),
    ('25400', '(25400) PDF 1.4 - 1.6 (Acrobat 5 - 8) - user and owner pass'),
    ('25500', '(25500) Stargazer Stellar Wallet XLM'),
    ('25600', '(25600) bcrypt(md5($pass)) / bcryptmd5'),
    ('25700', '(25700) MurmurHash'),
    ('25800', '(25800) bcrypt(sha1($pass)) / bcryptsha1'),
    ('25900', '(25900) KNX IP Secure - Device Authentication Code'),
    ('26000', '(26000) Mozilla key3.db'),
    ('26100', '(26100) Mozilla key4.db'),
    ('26200', '(26200) OpenEdge Progress Encode'),
    ('26300', '(26300) FortiGate256 (FortiOS256)'),
    ('26401', '(26401) AES-128-ECB NOKDF (PT = $salt, key = $pass)'),
    ('26402', '(26402) AES-192-ECB NOKDF (PT = $salt, key = $pass)'),
    ('26403', '(26403) AES-256-ECB NOKDF (PT = $salt, key = $pass)'),
    ('26500', '(26500) iPhone passcode (UID key + System Keybag)'),
    ('26600', '(26600) MetaMask Wallet'),
    ('26700', '(26700) SNMPv3 HMAC-SHA224-128'),
    ('26800', '(26800) SNMPv3 HMAC-SHA256-192'),
    ('26900', '(26900) SNMPv3 HMAC-SHA384-256'),
    ('27000', '(27000) NetNTLMv1 / NetNTLMv1+ESS (NT)'),
    ('27100', '(27100) NetNTLMv2 (NT)'),
    ('27200', '(27200) Ruby on Rails Restful Auth (one round, no sitekey)'),
    ('27300', '(27300) SNMPv3 HMAC-SHA512-384'),
    ('27400', '(27400) VMware VMX (PBKDF2-HMAC-SHA1 + AES-256-CBC)'),
    ('27500', '(27500) VirtualBox (PBKDF2-HMAC-SHA256 & AES-128-XTS)'),
    ('27600', '(27600) VirtualBox (PBKDF2-HMAC-SHA256 & AES-256-XTS)'),
    ('27700', '(27700) MultiBit Classic .wallet (scrypt)'),
    ('27800', '(27800) MurmurHash3'),
    ('27900', '(27900) CRC32C'),
    ('28000', '(28000) CRC64Jones'),
    ('28100', '(28100) Windows Hello PIN/Password'),
    ('28200', '(28200) Exodus Desktop Wallet (scrypt)'),
    ('28300', '(28300) Teamspeak 3 (channel hash)'),
    ('28400', '(28400) bcrypt(sha512($pass)) / bcryptsha512'),
    ('28501', '(28501) Bitcoin WIF private key (P2PKH), compressed'),
    ('28502', '(28502) Bitcoin WIF private key (P2PKH), uncompressed'),
    ('28503', '(28503) Bitcoin WIF private key (P2WPKH, Bech32), compressed'),
    ('28504', '(28504) Bitcoin WIF private key (P2WPKH, Bech32), uncompressed'),
    ('28505', '(28505) Bitcoin WIF private key (P2SH(P2WPKH)), compressed'),
    ('28506', '(28506) Bitcoin WIF private key (P2SH(P2WPKH)), uncompressed'),
    ('28600', '(28600) PostgreSQL SCRAM-SHA-256'),
    ('28700', '(28700) Amazon AWS4-HMAC-SHA256'),
    ('28800', '(28800) Kerberos 5, etype 17, DB'),
    ('28900', '(28900) Kerberos 5, etype 18, DB'),
    ('29000', "(29000) sha1($salt.sha1(utf16le($username).':'.utf16le($pass)))"),
    ('29100', '(29100) Flask Session Cookie ($salt.$salt.$pass)'),
    ('29200', '(29200) Radmin3'),
    ('29311', '(29311) TrueCrypt RIPEMD160 + XTS 512 bit'),
    ('29312', '(29312) TrueCrypt RIPEMD160 + XTS 1024 bit'),
    ('29313', '(29313) TrueCrypt RIPEMD160 + XTS 1536 bit'),
    ('29321', '(29321) TrueCrypt SHA512 + XTS 512 bit'),
    ('29322', '(29322) TrueCrypt SHA512 + XTS 1024 bit'),
    ('29323', '(29323) TrueCrypt SHA512 + XTS 1536 bit'),
    ('29331', '(29331) TrueCrypt Whirlpool + XTS 512 bit'),
    ('29332', '(29332) TrueCrypt Whirlpool + XTS 1024 bit'),
    ('29333', '(29333) TrueCrypt Whirlpool + XTS 1536 bit'),
    ('29341', '(29341) TrueCrypt RIPEMD160 + XTS 512 bit + boot-mode'),
    ('29342', '(29342) TrueCrypt RIPEMD160 + XTS 1024 bit + boot-mode'),
    ('29343', '(29343) TrueCrypt RIPEMD160 + XTS 1536 bit + boot-mode'),
    ('29411', '(29411) VeraCrypt RIPEMD160 + XTS 512 bit'),
    ('29412', '(29412) VeraCrypt RIPEMD160 + XTS 1024 bit'),
    ('29413', '(29413) VeraCrypt RIPEMD160 + XTS 1536 bit'),
    ('29421', '(29421) VeraCrypt SHA512 + XTS 512 bit'),
    ('29422', '(29422) VeraCrypt SHA512 + XTS 1024 bit'),
    ('29423', '(29423) VeraCrypt SHA512 + XTS 1536 bit'),
    ('29431', '(29431) VeraCrypt Whirlpool + XTS 512 bit'),
    ('29432', '(29432) VeraCrypt Whirlpool + XTS 1024 bit'),
    ('29433', '(29433) VeraCrypt Whirlpool + XTS 1536 bit'),
    ('29441', '(29441) VeraCrypt RIPEMD160 + XTS 512 bit + boot-mode'),
    ('29442', '(29442) VeraCrypt RIPEMD160 + XTS 1024 bit + boot-mode'),
    ('29443', '(29443) VeraCrypt RIPEMD160 + XTS 1536 bit + boot-mode'),
    ('29451', '(29451) VeraCrypt SHA256 + XTS 512 bit'),
    ('29452', '(29452) VeraCrypt SHA256 + XTS 1024 bit'),
    ('29453', '(29453) VeraCrypt SHA256 + XTS 1536 bit'),
    ('29461', '(29461) VeraCrypt SHA256 + XTS 512 bit + boot-mode'),
    ('29462', '(29462) VeraCrypt SHA256 + XTS 1024 bit + boot-mode'),
    ('29463', '(29463) VeraCrypt SHA256 + XTS 1536 bit + boot-mode'),
    ('29471', '(29471) VeraCrypt Streebog-512 + XTS 512 bit'),
    ('29472', '(29472) VeraCrypt Streebog-512 + XTS 1024 bit'),
    ('29473', '(29473) VeraCrypt Streebog-512 + XTS 1536 bit'),
    ('29481', '(29481) VeraCrypt Streebog-512 + XTS 512 bit + boot-mode'),
    ('29482', '(29482) VeraCrypt Streebog-512 + XTS 1024 bit + boot-mode'),
    ('29483', '(29483) VeraCrypt Streebog-512 + XTS 1536 bit + boot-mode'),
    ('29511', '(29511) LUKS v1 SHA-1 + AES'),
    ('29512', '(29512) LUKS v1 SHA-1 + Serpent'),
    ('29513', '(29513) LUKS v1 SHA-1 + Twofish'),
    ('29521', '(29521) LUKS v1 SHA-256 + AES'),
    ('29522', '(29522) LUKS v1 SHA-256 + Serpent'),
    ('29523', '(29523) LUKS v1 SHA-256 + Twofish'),
    ('29531', '(29531) LUKS v1 SHA-512 + AES'),
    ('29532', '(29532) LUKS v1 SHA-512 + Serpent'),
    ('29533', '(29533) LUKS v1 SHA-512 + Twofish'),
    ('29541', '(29541) LUKS v1 RIPEMD-160 + AES'),
    ('29542', '(29542) LUKS v1 RIPEMD-160 + Serpent'),
    ('29543', '(29543) LUKS v1 RIPEMD-160 + Twofish'),
    ('29600', '(29600) Terra Station Wallet (AES256-CBC(PBKDF2($pass)))'),
    ('29700', '(29700) KeePass 1 (AES/Twofish) and KeePass 2 (AES) - keyfile only mode'),
    ('30000', '(30000) Python Werkzeug MD5 (HMAC-MD5 (key = $salt))'),
    ('30120', '(30120) Python Werkzeug SHA256 (HMAC-SHA256 (key = $salt))'),
    ('32100', '(32100) Kerberos 5, etype 17, AS-REP'),
    ('32200', '(32200) Kerberos 5, etype 18, AS-REP'),
    ('99999', '(99999) Plaintext'),
]

KERBEROS_HASH_TYPE_CHOICES = [
    ('', '------SELECT------'),
    ('7500', '(7500) Kerberos 5, etype 23, AS-REQ Pre-Auth'),
    ('13100', '(13100) Kerberos 5, etype 23, TGS-REP'),
    ('18200', '(18200) Kerberos 5, etype 23, AS-REP'),
    ('19600', '(19600) Kerberos 5, etype 17, TGS-REP'),
    ('19700', '(19700) Kerberos 5, etype 18, TGS-REP'),
    ('19800', '(19800) Kerberos 5, etype 17, Pre-Auth'),
    ('19900', '(19900) Kerberos 5, etype 18, Pre-Auth'),
    ('28800', '(28800) Kerberos 5, etype 17, DB'),
    ('28900', '(28900) Kerberos 5, etype 18, DB'),
    ('32100', '(32100) Kerberos 5, etype 17, AS-REP'),
    ('32200', '(32200) Kerberos 5, etype 18, AS-REP'),
]

NETNTLM_HASH_TYPE_CHOICES = [
    ('', '------SELECT------'),
    ('5500', '(5500) NetNTLMv1 / NetNTLMv1+ESS'),
    ('5600', '(5600) NetNTLMv2'),
    ('27000', '(27000) NetNTLMv1 / NetNTLMv1+ESS (NT)'),
    ('27100', '(27100) NetNTLMv2 (NT)'),
]

SHADOW_HASH_TYPE_CHOICES = [
    ('', '------SELECT------'),
    ('500', '(500) md5crypt, MD5 (Unix), Cisco-IOS $1$ (MD5)'),
    ('1500', '(1500) descrypt, DES (Unix), Traditional DES'),
    ('1800', '(1800) sha512crypt $6$, SHA512 (Unix)'),
    ('3200', '(3200) bcrypt $2*$, Blowfish (Unix)'),
    ('7400', '(7400) sha256crypt $5$, SHA256 (Unix)'),
    ('12400', '(12400) BSDi Crypt, Extended DES'),
    ('15100', '(15100) Juniper/NetBSD sha1crypt'),
]

HASH_ONLY_AUTO_RULES = {
    '12': ('hexsalt', 32),
    '23': ('hexsalt', 32),
    '24': ('hexsalt', 32),
    '30': ('hexsalt', 32),
    '40': ('hexsalt', 32),
    '50': ('hexsalt', 32),
    '60': ('hexsalt', 32),
    '70': ('hex', 32),
    '112': ('hexsalt', 40),
    '125': ('hex', 50),
    '130': ('hexsalt', 40),
    '140': ('hexsalt', 40),
    '141': ('prefix', '$episerver$'),
    '150': ('hexsalt', 40),
    '160': ('hexsalt', 40),
    '170': ('hex', 40),
    '200': ('hex', 16),
    '600': ('prefix', '$BLAKE2$'),
    '610': ('prefix', '$BLAKE2$'),
    '620': ('prefix', '$BLAKE2$'),
    '1400': ('hex', 64),
    '1421': ('hex', 70),
    '1430': ('hexsalt', 64),
    '1440': ('hexsalt', 64),
    '1441': ('prefix', '$episerver$'),
    '1450': ('hexsalt', 64),
    '1460': ('hexsalt', 64),
    '1470': ('hex', 64),
    '1600': ('prefix', '$apr1$'),
    '1722': ('hex', 136),
    '1730': ('hexsalt', 128),
    '1740': ('hexsalt', 128),
    '1750': ('hexsalt', 128),
    '1760': ('hexsalt', 128),
    '1770': ('hex', 128),
    '2600': ('hex', 32),
    '2612': ('prefix', '$PHPS$'),
    '3100': ('hexsalt', 16),
    '3500': ('hex', 32),
    '3710': ('hexsalt', 32),
    '3910': ('hexsalt', 32),
    '4010': ('hexsalt', 32),
    '4110': ('hexsalt', 32),
    '4300': ('hex', 32),
    '4400': ('hex', 32),
    '4410': ('hexsalt', 32),
    '4500': ('hex', 40),
    '4510': ('hexsalt', 40),
    '4520': ('hexsalt', 40),
    '4521': ('hexsalt', 40),
    '4700': ('hex', 40),
    '4710': ('hexsalt', 40),
    '4711': ('hexsalt', 40),
    '4800': ('hexsalt', 32),
    '4900': ('hexsalt', 40),
    '5000': ('hexsalt', 40),
    '5100': ('hex', 16),
    '5800': ('hexsalt', 40),
    '6100': ('hex', 128),
    '6800': ('hexsalt', 32),
    '6900': ('hex', 64),
    '7401': ('prefix', '$mysql$'),
    '7500': ('prefix', '$krb5pa$'),
    '8400': ('hexsalt', 40),
    '8500': ('prefix', '$racf$'),
    '8600': ('hex', 32),
    '8800': ('prefix', '$fde$'),
    '8900': ('litprefix', 'SCRYPT'),
    '9200': ('prefix', '$8$'),
    '9300': ('prefix', '$9$'),
    '9700': ('prefix', '$oldoffice$'),
    '9710': ('prefix', '$oldoffice$'),
    '9720': ('prefix', '$oldoffice$'),
    '9800': ('prefix', '$oldoffice$'),
    '9810': ('prefix', '$oldoffice$'),
    '9820': ('prefix', '$oldoffice$'),
    '10200': ('prefix', '$cram_md5$'),
    '10400': ('prefix', '$pdf$'),
    '10410': ('prefix', '$pdf$'),
    '10420': ('prefix', '$pdf$'),
    '10500': ('prefix', '$pdf$'),
    '10600': ('prefix', '$pdf$'),
    '10700': ('prefix', '$pdf$'),
    '10800': ('hex', 96),
    '10810': ('hexsalt', 96),
    '10820': ('hexsalt', 96),
    '10830': ('hexsalt', 96),
    '10840': ('hexsalt', 96),
    '10870': ('hex', 96),
    '11100': ('prefix', '$postgres$'),
    '11200': ('prefix', '$mysqlna$'),
    '11300': ('prefix', '$bitcoin$'),
    '11400': ('prefix', '$sip$'),
    '11600': ('prefix', '$7z$'),
    '11700': ('hex', 64),
    '11750': ('hexsalt', 64),
    '11760': ('hexsalt', 64),
    '11800': ('hex', 128),
    '11850': ('hexsalt', 128),
    '11860': ('hexsalt', 128),
    '12200': ('prefix', '$ecryptfs$'),
    '12300': ('hex', 160),
    '12500': ('prefix', '$RAR3$'),
    '12600': ('hexsalt', 64),
    '12700': ('prefix', '$blockchain$'),
    '12900': ('hex', 160),
    '13000': ('prefix', '$rar5$'),
    '13100': ('prefix', '$krb5tgs$'),
    '13200': ('prefix', '$axcrypt$'),
    '13300': ('prefix', '$axcrypt_sha1$'),
    '13400': ('prefix', '$keepass$'),
    '13500': ('hexsalt', 40),
    '13600': ('prefix', '$zip2$'),
    '14100': ('hexsalt', 16),
    '14400': ('hexsalt', 40),
    '14500': ('prefix', '$cryptoapi$'),
    '14700': ('prefix', '$itunes_backup$'),
    '14800': ('prefix', '$itunes_backup$'),
    '15000': ('hexsalt', 128),
    '15200': ('prefix', '$blockchain$'),
    '15300': ('prefix', '$DPAPImk$'),
    '15310': ('prefix', '$DPAPImk$'),
    '15400': ('prefix', '$chacha20$'),
    '15500': ('prefix', '$jksprivk$'),
    '15600': ('prefix', '$ethereum$'),
    '15700': ('prefix', '$ethereum$'),
    '15900': ('prefix', '$DPAPImk$'),
    '15910': ('prefix', '$DPAPImk$'),
    '16100': ('prefix', '$tacacs-plus$'),
    '16200': ('prefix', '$ASN$'),
    '16300': ('prefix', '$ethereum$'),
    '16600': ('prefix', '$electrum$'),
    '16700': ('prefix', '$fvde$'),
    '16800': ('hexsalt', 32),
    '16801': ('hexsalt', 32),
    '16900': ('prefix', '$ansible$'),
    '17010': ('prefix', '$gpg$'),
    '17200': ('prefixes', ('$pkzip$', '$pkzip2$')),
    '17210': ('prefixes', ('$pkzip$', '$pkzip2$')),
    '17220': ('prefixes', ('$pkzip$', '$pkzip2$')),
    '17225': ('prefixes', ('$pkzip$', '$pkzip2$')),
    '17230': ('prefixes', ('$pkzip$', '$pkzip2$')),
    '17300': ('hex', 56),
    '17400': ('hex', 64),
    '17500': ('hex', 96),
    '17600': ('hex', 128),
    '17700': ('hex', 56),
    '17800': ('hex', 64),
    '17900': ('hex', 96),
    '18200': ('prefix', '$krb5asrep$'),
    '18300': ('prefix', '$fvde$'),
    '18400': ('prefix', '$odf$'),
    '18500': ('hex', 40),
    '18600': ('prefix', '$odf$'),
    '18700': ('hex', 8),
    '18900': ('prefix', '$ab$'),
    '19300': ('hexsalt', 40),
    '19500': ('hexsalt', 40),
    '19600': ('prefix', '$krb5tgs$'),
    '19700': ('prefix', '$krb5tgs$'),
    '19800': ('prefix', '$krb5pa$'),
    '19900': ('prefix', '$krb5pa$'),
    '20011': ('prefix', '$diskcryptor$'),
    '20012': ('prefix', '$diskcryptor$'),
    '20013': ('prefix', '$diskcryptor$'),
    '20200': ('prefix', '$pbkdf2-sha512$'),
    '20300': ('prefix', '$pbkdf2-sha256$'),
    '20400': ('prefix', '$pbkdf2$'),
    '20500': ('hex', 24),
    '20510': ('hex', 24),
    '20710': ('hexsalt', 64),
    '20711': ('prefix', '$SHA$'),
    '20720': ('hexsalt', 64),
    '20800': ('hex', 64),
    '20900': ('hex', 32),
    '21000': ('hex', 128),
    '21100': ('hexsalt', 40),
    '21200': ('hexsalt', 32),
    '21300': ('hexsalt', 32),
    '21400': ('hex', 64),
    '21420': ('hexsalt', 64),
    '21500': ('prefix', '$solarwinds$'),
    '21501': ('prefix', '$solarwinds$'),
    '21700': ('prefix', '$electrum$'),
    '21800': ('prefix', '$electrum$'),
    '22100': ('prefix', '$bitlocker$'),
    '22300': ('hexsalt', 64),
    '22301': ('prefix', '$telegram$'),
    '22400': ('prefix', '$aescrypt$'),
    '22500': ('prefix', '$multibit$'),
    '22600': ('prefix', '$telegram$'),
    '22700': ('prefix', '$multibit$'),
    '22911': ('prefix', '$sshng$'),
    '22921': ('prefix', '$sshng$'),
    '22931': ('prefix', '$sshng$'),
    '22941': ('prefix', '$sshng$'),
    '22951': ('prefix', '$sshng$'),
    '23001': ('prefix', '$zip3$'),
    '23002': ('prefix', '$zip3$'),
    '23003': ('prefix', '$zip3$'),
    '23100': ('prefix', '$keychain$'),
    '23200': ('prefix', '$xmpp-scram$'),
    '23300': ('prefix', '$iwork$'),
    '23400': ('prefix', '$bitwarden$'),
    '23500': ('prefix', '$axcrypt$'),
    '23600': ('prefix', '$axcrypt$'),
    '23700': ('prefix', '$RAR3$'),
    '23800': ('prefix', '$RAR3$'),
    '23900': ('prefix', '$bcve$'),
    '24100': ('prefix', '$mongodb-scram$'),
    '24200': ('prefix', '$mongodb-scram$'),
    '24300': ('hexsalt', 40),
    '24410': ('prefix', '$PEM$'),
    '24420': ('prefix', '$PEM$'),
    '24500': ('prefix', '$telegram$'),
    '24600': ('litprefix', 'SQLCIPHER'),
    '24700': ('hex', 10),
    '25000': ('prefix', '$SNMPv3$'),
    '25100': ('prefix', '$SNMPv3$'),
    '25200': ('prefix', '$SNMPv3$'),
    '25300': ('prefix', '$office$'),
    '25400': ('prefix', '$pdf$'),
    '25500': ('prefix', '$stellar$'),
    '25600': ('prefix', '$2a$'),
    '25800': ('prefix', '$2a$'),
    '25900': ('prefix', '$knx-ip-secure-device-authentication-code$'),
    '26000': ('prefix', '$mozilla$'),
    '26100': ('prefix', '$mozilla$'),
    '26401': ('hexsalt', 32),
    '26402': ('hexsalt', 32),
    '26403': ('hexsalt', 32),
    '26500': ('prefix', '$uido$'),
    '26600': ('prefix', '$metamask$'),
    '26700': ('prefix', '$SNMPv3$'),
    '26800': ('prefix', '$SNMPv3$'),
    '26900': ('prefix', '$SNMPv3$'),
    '27200': ('hexsalt', 40),
    '27300': ('prefix', '$SNMPv3$'),
    '27400': ('prefix', '$vmx$'),
    '27500': ('prefix', '$vbox$'),
    '27600': ('prefix', '$vbox$'),
    '27700': ('prefix', '$multibit$'),
    '28000': ('hexsalt', 16),
    '28100': ('prefix', '$WINHELLO$'),
    '28200': ('litprefix', 'EXODUS'),
    '28300': ('prefix', '$teamspeak$'),
    '28400': ('prefix', '$2a$'),
    '28700': ('prefix', '$AWS-Sig-v4$'),
    '28800': ('prefix', '$krb5db$'),
    '28900': ('prefix', '$krb5db$'),
    '29000': ('hexsalt', 40),
    '29200': ('prefix', '$radmin3$'),
    '29311': ('prefix', '$truecrypt$'),
    '29312': ('prefix', '$truecrypt$'),
    '29313': ('prefix', '$truecrypt$'),
    '29321': ('prefix', '$truecrypt$'),
    '29322': ('prefix', '$truecrypt$'),
    '29323': ('prefix', '$truecrypt$'),
    '29331': ('prefix', '$truecrypt$'),
    '29332': ('prefix', '$truecrypt$'),
    '29333': ('prefix', '$truecrypt$'),
    '29341': ('prefix', '$truecrypt$'),
    '29342': ('prefix', '$truecrypt$'),
    '29343': ('prefix', '$truecrypt$'),
    '29411': ('prefix', '$veracrypt$'),
    '29412': ('prefix', '$veracrypt$'),
    '29413': ('prefix', '$veracrypt$'),
    '29421': ('prefix', '$veracrypt$'),
    '29422': ('prefix', '$veracrypt$'),
    '29423': ('prefix', '$veracrypt$'),
    '29431': ('prefix', '$veracrypt$'),
    '29432': ('prefix', '$veracrypt$'),
    '29433': ('prefix', '$veracrypt$'),
    '29441': ('prefix', '$veracrypt$'),
    '29442': ('prefix', '$veracrypt$'),
    '29443': ('prefix', '$veracrypt$'),
    '29451': ('prefix', '$veracrypt$'),
    '29452': ('prefix', '$veracrypt$'),
    '29453': ('prefix', '$veracrypt$'),
    '29461': ('prefix', '$veracrypt$'),
    '29462': ('prefix', '$veracrypt$'),
    '29463': ('prefix', '$veracrypt$'),
    '29471': ('prefix', '$veracrypt$'),
    '29472': ('prefix', '$veracrypt$'),
    '29473': ('prefix', '$veracrypt$'),
    '29481': ('prefix', '$veracrypt$'),
    '29482': ('prefix', '$veracrypt$'),
    '29483': ('prefix', '$veracrypt$'),
    '29511': ('prefix', '$luks$'),
    '29512': ('prefix', '$luks$'),
    '29513': ('prefix', '$luks$'),
    '29521': ('prefix', '$luks$'),
    '29522': ('prefix', '$luks$'),
    '29523': ('prefix', '$luks$'),
    '29531': ('prefix', '$luks$'),
    '29532': ('prefix', '$luks$'),
    '29533': ('prefix', '$luks$'),
    '29541': ('prefix', '$luks$'),
    '29542': ('prefix', '$luks$'),
    '29543': ('prefix', '$luks$'),
    '29700': ('prefix', '$keepass$'),
    '32100': ('prefix', '$krb5asrep$17$'),
    '32200': ('prefix', '$krb5asrep$18$'),
}


# Per-mode case normalisation, so a stored hash is spelled the way hashcat will
# spell it back. Consumed by hashview.utils.utils.normalize_hash_case, which
# carries the why; in short, hashcat parses hex case-insensitively and re-emits
# it through a lower-case table, so an upper-case paste is cracked and then never
# matches the md5(ciphertext) lookup that ingests the crack.
#
# Value is (span, case). The span says WHICH PART of the line to fold, and every
# one but 'line' is applied only if that part is pure hex -- folding hex cannot
# change the value a hash denotes, which is what makes this safe to do in bulk:
#
#   'all'             the whole ciphertext is one hex digest
#   ('after', marker) hex follows a fixed marker the line must start with ('0x')
#   ('head', sep)     the digest runs from the start to the first `sep`
#   ('tail', sep)     the digest runs from the last `sep` to the end
#   'fields'          several hex fields, every one of them folded
#   'line'            fold everything, salt included (hashcat's OPTS_TYPE_ST_LOWER)
#
# Derived from hashcat 6.2.6 and verified against it: for each mode, every
# re-cased spelling of its own example hash was put to `hashcat --left` (which
# prints exactly what the outfile, potfile and --show print) and the rule kept
# only if it reproduced hashcat's answer for all of them. Three groups of modes
# are therefore absent, and keep the behaviour every mode had before -- stored
# exactly as uploaded:
#
#   * hashcat echoes the line verbatim (OPTS_TYPE_HASH_COPY) -- 501, 7100, 10600,
#     10700, 10900, 11300, 11400, 11900, 12000, 12001, 12100, 12700, 15200, 16400;
#   * the format carries a free-text field hashcat hands back untouched, which
#     'fields' would fold if it ever held a hex-looking value ('deadbeef' is a
#     plausible account name) -- 13100, 18200, 19600, 19700, 32100, 32200 (the
#     Kerberos principal and realm) and 28700 (the AWS region and service). The
#     Kerberos ones have normalize_kerberos_hash on their own file_type in any
#     case;
#   * hashcat refuses a re-cased hash outright, so there was nothing to measure
#     -- 8000 (Sybase ASE) among them, which will not load upper-case hex at all.
HASH_CASE_RULES = {
    # the whole ciphertext is one hex digest
    '0': ('all', 'lower'),            # MD5
    '70': ('all', 'lower'),           # md5(utf16le($pass))
    '100': ('all', 'lower'),          # SHA1
    '122': ('all', 'lower'),          # macOS v10.4, macOS v10.5, macOS v10.6
    '125': ('all', 'lower'),          # ArubaOS
    '170': ('all', 'lower'),          # sha1(utf16le($pass))
    '200': ('all', 'lower'),          # MySQL323
    '300': ('all', 'lower'),          # MySQL4.1/MySQL5
    '900': ('all', 'lower'),          # MD4
    '1000': ('all', 'lower'),         # NTLM
    '1300': ('all', 'lower'),         # SHA2-224
    '1400': ('all', 'lower'),         # SHA2-256
    '1470': ('all', 'lower'),         # sha256(utf16le($pass))
    '1700': ('all', 'lower'),         # SHA2-512
    '1722': ('all', 'lower'),         # macOS v10.7
    '1770': ('all', 'lower'),         # sha512(utf16le($pass))
    '2600': ('all', 'lower'),         # md5(md5($pass))
    '3500': ('all', 'lower'),         # md5(md5(md5($pass)))
    '4300': ('all', 'lower'),         # md5(strtoupper(md5($pass)))
    '4400': ('all', 'lower'),         # md5(sha1($pass))
    '4500': ('all', 'lower'),         # sha1(sha1($pass))
    '4700': ('all', 'lower'),         # sha1(md5($pass))
    '5100': ('all', 'lower'),         # Half MD5
    '6000': ('all', 'lower'),         # RIPEMD-160
    '6100': ('all', 'lower'),         # Whirlpool
    '6900': ('all', 'lower'),         # GOST R 34.11-94
    '8100': ('all', 'lower'),         # Citrix NetScaler (SHA1)
    '8600': ('all', 'lower'),         # Lotus Notes/Domino 5
    '9900': ('all', 'lower'),         # Radmin2
    '10800': ('all', 'lower'),        # SHA2-384
    '10870': ('all', 'lower'),        # sha384(utf16le($pass))
    '11700': ('all', 'lower'),        # GOST R 34.11-2012 (Streebog) 256-bit, big-en
    '11800': ('all', 'lower'),        # GOST R 34.11-2012 (Streebog) 512-bit, big-en
    '12300': ('all', 'upper'),        # Oracle T: Type (Oracle 12+)
    '12900': ('all', 'lower'),        # Android FDE (Samsung DEK)
    '17300': ('all', 'lower'),        # SHA3-224
    '17400': ('all', 'lower'),        # SHA3-256
    '17500': ('all', 'lower'),        # SHA3-384
    '17600': ('all', 'lower'),        # SHA3-512
    '17700': ('all', 'lower'),        # Keccak-224
    '17800': ('all', 'lower'),        # Keccak-256
    '17900': ('all', 'lower'),        # Keccak-384
    '18000': ('all', 'lower'),        # Keccak-512
    '18500': ('all', 'lower'),        # sha1(md5(md5($pass)))
    '18700': ('all', 'lower'),        # Java Object hashCode()
    '20500': ('all', 'lower'),        # PKZIP Master Key
    '20510': ('all', 'lower'),        # PKZIP Master Key (6 byte optimization)
    '20800': ('all', 'lower'),        # sha256(md5($pass))
    '20900': ('all', 'lower'),        # md5(sha1($pass).md5($pass).sha1($pass))
    '21000': ('all', 'lower'),        # BitShares v0.x - sha512(sha512_bin(pass))
    '21400': ('all', 'lower'),        # sha256(sha256_bin($pass))
    '24700': ('all', 'lower'),        # Stuffit5

    # hex behind a fixed marker ('0x…')
    '131': (('after', '0x'), 'lower'),   # MSSQL (2000)
    '132': (('after', '0x'), 'lower'),   # MSSQL (2005)
    '600': (('after', '$BLAKE2$'), 'lower'),   # BLAKE2b-512
    '1731': (('after', '0x'), 'lower'),  # MSSQL (2012, 2014)
    '13300': (('after', '$axcrypt_sha1$'), 'lower'),  # AxCrypt 1 in-memory SHA1

    # leading digest, up to the first separator; the rest is echoed verbatim
    '10': (('head', ':'), 'lower'),   # md5($pass.$salt)
    '11': (('head', ':'), 'lower'),   # Joomla < 2.5.18
    '12': (('head', ':'), 'lower'),   # PostgreSQL
    '20': (('head', ':'), 'lower'),   # md5($salt.$pass)
    '21': (('head', ':'), 'lower'),   # osCommerce, xt:Commerce
    '23': (('head', ':'), 'lower'),   # Skype
    '24': (('head', ':'), 'lower'),   # SolarWinds Serv-U
    '30': (('head', ':'), 'lower'),   # md5(utf16le($pass).$salt)
    '40': (('head', ':'), 'lower'),   # md5($salt.utf16le($pass))
    '50': (('head', ':'), 'lower'),   # HMAC-MD5 (key = $pass)
    '60': (('head', ':'), 'lower'),   # HMAC-MD5 (key = $salt)
    '110': (('head', ':'), 'lower'),  # sha1($pass.$salt)
    '112': (('head', ':'), 'lower'),  # Oracle S: Type (Oracle 11+)
    '120': (('head', ':'), 'lower'),  # sha1($salt.$pass)
    '130': (('head', ':'), 'lower'),  # sha1(utf16le($pass).$salt)
    '140': (('head', ':'), 'lower'),  # sha1($salt.utf16le($pass))
    '150': (('head', ':'), 'lower'),  # HMAC-SHA1 (key = $pass)
    '160': (('head', ':'), 'lower'),  # HMAC-SHA1 (key = $salt)
    '1410': (('head', ':'), 'lower'),  # sha256($pass.$salt)
    '1420': (('head', ':'), 'lower'),  # sha256($salt.$pass)
    '1430': (('head', ':'), 'lower'),  # sha256(utf16le($pass).$salt)
    '1440': (('head', ':'), 'lower'),  # sha256($salt.utf16le($pass))
    '1450': (('head', ':'), 'lower'),  # HMAC-SHA256 (key = $pass)
    '1460': (('head', ':'), 'lower'),  # HMAC-SHA256 (key = $salt)
    '1710': (('head', ':'), 'lower'),  # sha512($pass.$salt)
    '1720': (('head', ':'), 'lower'),  # sha512($salt.$pass)
    '1730': (('head', ':'), 'lower'),  # sha512(utf16le($pass).$salt)
    '1740': (('head', ':'), 'lower'),  # sha512($salt.utf16le($pass))
    '1750': (('head', ':'), 'lower'),  # HMAC-SHA512 (key = $pass)
    '1760': (('head', ':'), 'lower'),  # HMAC-SHA512 (key = $salt)
    '2611': (('head', ':'), 'lower'),  # vBulletin < v3.8.5
    '2711': (('head', ':'), 'lower'),  # vBulletin >= v3.8.5
    '2811': (('head', ':'), 'lower'),  # MyBB 1.2+, IPB2+ (Invision Power Board)
    '3100': (('head', ':'), 'upper'),  # Oracle H: Type (Oracle 7+)
    '3710': (('head', ':'), 'lower'),  # md5($salt.md5($pass))
    '3800': (('head', ':'), 'lower'),  # md5($salt.$pass.$salt)
    '3910': (('head', ':'), 'lower'),  # md5(md5($pass).md5($salt))
    '4010': (('head', ':'), 'lower'),  # md5($salt.md5($salt.$pass))
    '4110': (('head', ':'), 'lower'),  # md5($salt.md5($pass.$salt))
    '4410': (('head', ':'), 'lower'),  # md5(sha1($pass).$salt)
    '4510': (('head', ':'), 'lower'),  # sha1(sha1($pass).$salt)
    '4520': (('head', ':'), 'lower'),  # sha1($salt.sha1($pass))
    '4521': (('head', ':'), 'lower'),  # Redmine
    '4522': (('head', ':'), 'lower'),  # PunBB
    '4710': (('head', ':'), 'lower'),  # sha1(md5($pass).$salt)
    '4711': (('head', ':'), 'lower'),  # Huawei sha1(md5($pass).$salt)
    '4900': (('head', ':'), 'lower'),  # sha1($salt.$pass.$salt)
    '5000': (('head', ':'), 'lower'),  # sha1(sha1($salt.$pass.$salt))
    '5800': (('head', ':'), 'lower'),  # Samsung Android Password/PIN
    '6800': (('head', ':'), 'lower'),  # LastPass + LastPass sniffed
    '8400': (('head', ':'), 'lower'),  # WBB3 (Woltlab Burning Board)
    '10100': (('head', ':'), 'lower'),  # SipHash
    '10810': (('head', ':'), 'lower'),  # sha384($pass.$salt)
    '10820': (('head', ':'), 'lower'),  # sha384($salt.$pass)
    '10830': (('head', ':'), 'lower'),  # sha384(utf16le($pass).$salt)
    '10840': (('head', ':'), 'lower'),  # sha384($salt.utf16le($pass))
    '11000': (('head', ':'), 'lower'),  # PrestaShop
    '11500': (('head', ':'), 'lower'),  # CRC32
    '11750': (('head', ':'), 'lower'),  # HMAC-Streebog-256 (key = $pass), big-endian
    '11760': (('head', ':'), 'lower'),  # HMAC-Streebog-256 (key = $salt), big-endian
    '11850': (('head', ':'), 'lower'),  # HMAC-Streebog-512 (key = $pass), big-endian
    '11860': (('head', ':'), 'lower'),  # HMAC-Streebog-512 (key = $salt), big-endian
    '12600': (('head', ':'), 'lower'),  # ColdFusion 10+
    '13800': (('head', ':'), 'lower'),  # Windows Phone 8+ PIN/password
    '13900': (('head', ':'), 'lower'),  # OpenCart
    '14000': (('head', ':'), 'lower'),  # DES (PT = $salt, key = $pass)
    '14100': (('head', ':'), 'lower'),  # 3DES (PT = $salt, key = $pass)
    '14400': (('head', ':'), 'lower'),  # sha1(CX)
    '14900': (('head', ':'), 'lower'),  # Skip32 (PT = $salt, key = $pass)
    '15000': (('head', ':'), 'lower'),  # FileZilla Server >= 0.9.55
    '19300': (('head', ':'), 'lower'),  # sha1($salt1.$pass.$salt2)
    '19500': (('head', ':'), 'lower'),  # Ruby on Rails Restful-Authentication
    '20710': (('head', ':'), 'lower'),  # sha256(sha256($pass).$salt)
    '20720': (('head', ':'), 'lower'),  # sha256($salt.sha256($pass))
    '21100': (('head', ':'), 'lower'),  # sha1(md5($pass.$salt))
    '21200': (('head', ':'), 'lower'),  # md5(sha1($salt).md5($pass))
    '21300': (('head', ':'), 'lower'),  # md5($salt.sha1($salt.$pass))
    '21420': (('head', ':'), 'lower'),  # sha256($salt.sha256_bin($pass))
    '22300': (('head', ':'), 'lower'),  # sha256($salt.$pass.$salt)
    '24300': (('head', ':'), 'lower'),  # sha1($salt.sha1($pass.$salt))
    '25700': (('head', ':'), 'lower'),  # MurmurHash
    '26401': (('head', ':'), 'lower'),  # AES-128-ECB NOKDF (PT = $salt, key = $pass)
    '26402': (('head', ':'), 'lower'),  # AES-192-ECB NOKDF (PT = $salt, key = $pass)
    '26403': (('head', ':'), 'lower'),  # AES-256-ECB NOKDF (PT = $salt, key = $pass)
    '27200': (('head', ':'), 'lower'),  # Ruby on Rails Restful Auth (one round, no si
    '27800': (('head', ':'), 'lower'),  # MurmurHash3
    '27900': (('head', ':'), 'lower'),  # CRC32C
    '28000': (('head', ':'), 'lower'),  # CRC64Jones

    # trailing digest, after the last separator
    '124': (('tail', '$'), 'lower'),  # Django (SHA-1)
    '2612': (('tail', '$'), 'lower'),  # PHPS
    '3711': (('tail', '$'), 'lower'),  # MediaWiki B type
    '7300': (('tail', ':'), 'lower'),  # IPMI2 RAKP HMAC-SHA1
    '7401': (('tail', '*'), 'upper'),  # MySQL $A$ (sha256crypt)
    '7500': (('tail', '$'), 'lower'),  # Kerberos 5, etype 23, AS-REQ Pre-Auth
    '7700': (('tail', '$'), 'upper'),  # SAP CODVN B (BCODE)
    '7701': (('tail', '$'), 'upper'),  # SAP CODVN B (BCODE) from RFC_READ_TABLE
    '7800': (('tail', '$'), 'upper'),  # SAP CODVN F/G (PASSCODE)
    '7801': (('tail', '$'), 'upper'),  # SAP CODVN F/G (PASSCODE) from RFC_READ_TABLE
    '8500': (('tail', '*'), 'upper'),  # RACF
    '9820': (('tail', ':'), 'lower'),  # MS Office <= 2003 $3, SHA1 + RC4, collider #
    '11100': (('tail', '*'), 'lower'),  # PostgreSQL CRAM (MD5)
    '11200': (('tail', '*'), 'lower'),  # MySQL CRAM (SHA1)
    '11600': (('tail', '$'), 'lower'),  # 7-Zip
    '12200': (('tail', '$'), 'lower'),  # eCryptfs
    '13000': (('tail', '$'), 'lower'),  # RAR5
    '14500': (('tail', '$'), 'lower'),  # Linux Kernel Crypto API (2.4)
    '15300': (('tail', '*'), 'lower'),  # DPAPI masterkey file v1 (context 1 and 2)
    '15310': (('tail', '*'), 'lower'),  # DPAPI masterkey file v1 (context 3)
    '15400': (('tail', '*'), 'lower'),  # ChaCha20
    '15600': (('tail', '*'), 'lower'),  # Ethereum Wallet, PBKDF2-HMAC-SHA256
    '15700': (('tail', '*'), 'lower'),  # Ethereum Wallet, SCRYPT
    '16200': (('tail', '*'), 'lower'),  # Apple Secure Notes
    '16600': (('tail', '*'), 'lower'),  # Electrum Wallet (Salt-Type 1-3)
    '16700': (('tail', '$'), 'lower'),  # FileVault 2
    '18300': (('tail', '$'), 'lower'),  # Apple File System (APFS)
    '18400': (('tail', '*'), 'lower'),  # Open Document Format (ODF) 1.2 (SHA-256, AES
    '19800': (('tail', '$'), 'lower'),  # Kerberos 5, etype 17, Pre-Auth
    '19900': (('tail', '$'), 'lower'),  # Kerberos 5, etype 18, Pre-Auth
    '20011': (('tail', '*'), 'lower'),  # DiskCryptor SHA512 + XTS 512 bit
    '20012': (('tail', '*'), 'lower'),  # DiskCryptor SHA512 + XTS 1024 bit
    '20013': (('tail', '*'), 'lower'),  # DiskCryptor SHA512 + XTS 1536 bit
    '20711': (('tail', '$'), 'lower'),  # AuthMe sha256
    '21600': (('tail', '$'), 'lower'),  # Web2py pbkdf2-sha512
    '22911': (('tail', '$'), 'lower'),  # RSA/DSA/EC/OpenSSH Private Keys ($0$)
    '22921': (('tail', '$'), 'lower'),  # RSA/DSA/EC/OpenSSH Private Keys ($6$)
    '22931': (('tail', '$'), 'lower'),  # RSA/DSA/EC/OpenSSH Private Keys ($1, $3$)
    '22941': (('tail', '$'), 'lower'),  # RSA/DSA/EC/OpenSSH Private Keys ($4$)
    '22951': (('tail', '$'), 'lower'),  # RSA/DSA/EC/OpenSSH Private Keys ($5$)
    '23200': (('tail', '$'), 'lower'),  # XMPP SCRAM PBKDF2-SHA1
    '28800': (('tail', '$'), 'lower'),  # Kerberos 5, etype 17, DB
    '28900': (('tail', '$'), 'lower'),  # Kerberos 5, etype 18, DB
    '30000': (('tail', '$'), 'lower'),  # Python Werkzeug MD5 (HMAC-MD5 (key = $salt))
    '30120': (('tail', '$'), 'lower'),  # Python Werkzeug SHA256 (HMAC-SHA256 (key = $

    # several hex fields, all of them folded
    '8800': ('fields', 'lower'),      # Android FDE <= 4.3
    '9400': ('fields', 'lower'),      # MS Office 2007
    '9500': ('fields', 'lower'),      # MS Office 2010
    '9600': ('fields', 'lower'),      # MS Office 2013
    '9700': ('fields', 'lower'),      # MS Office <= 2003 $0/$1, MD5 + RC4
    '9720': ('fields', 'lower'),      # MS Office <= 2003 $0/$1, MD5 + RC4, collider
    '9800': ('fields', 'lower'),      # MS Office <= 2003 $3/$4, SHA1 + RC4
    '10420': ('fields', 'lower'),     # PDF 1.1 - 1.3 (Acrobat 2 - 4), collider #2
    '12500': ('fields', 'lower'),     # RAR3-hp
    '13200': ('fields', 'lower'),     # AxCrypt 1
    '13400': ('fields', 'lower'),     # KeePass 1 (AES/Twofish) and KeePass 2 (AES)
    '14800': ('fields', 'lower'),     # iTunes backup >= 10.0
    '15900': ('fields', 'lower'),     # DPAPI masterkey file v2 (context 1 and 2)
    '15910': ('fields', 'lower'),     # DPAPI masterkey file v2 (context 3)
    '16300': ('fields', 'lower'),     # Ethereum Pre-Sale Wallet, PBKDF2-HMAC-SHA256
    '16900': ('fields', 'lower'),     # Ansible Vault
    '18600': ('fields', 'lower'),     # Open Document Format (ODF) 1.1 (SHA-1, Blowf
    '18900': ('fields', 'lower'),     # Android Backup
    '21700': ('fields', 'lower'),     # Electrum Wallet (Salt-Type 4)
    '21800': ('fields', 'lower'),     # Electrum Wallet (Salt-Type 5)
    '22100': ('fields', 'lower'),     # BitLocker
    '22400': ('fields', 'lower'),     # AES Crypt (SHA256)
    '22500': ('fields', 'lower'),     # MultiBit Classic .key (MD5)
    '22600': ('fields', 'lower'),     # Telegram Desktop < v2.1.14 (PBKDF2-HMAC-SHA1
    '22700': ('fields', 'lower'),     # MultiBit HD (scrypt)
    '23100': ('fields', 'lower'),     # Apple Keychain
    '23300': ('fields', 'lower'),     # Apple iWork
    '23500': ('fields', 'lower'),     # AxCrypt 2 AES-128
    '23600': ('fields', 'lower'),     # AxCrypt 2 AES-256
    '23900': ('fields', 'lower'),     # BestCrypt v3 Volume Encryption
    '24410': ('fields', 'lower'),     # PKCS#8 Private Keys (PBKDF2-HMAC-SHA1 + 3DES
    '24420': ('fields', 'lower'),     # PKCS#8 Private Keys (PBKDF2-HMAC-SHA256 + 3D
    '24500': ('fields', 'lower'),     # Telegram Desktop >= v2.1.14 (PBKDF2-HMAC-SHA
    '24600': ('fields', 'lower'),     # SQLCipher
    '25000': ('fields', 'lower'),     # SNMPv3 HMAC-MD5-96/HMAC-SHA1-96
    '25100': ('fields', 'lower'),     # SNMPv3 HMAC-MD5-96
    '25200': ('fields', 'lower'),     # SNMPv3 HMAC-SHA1-96
    '25400': ('fields', 'lower'),     # PDF 1.4 - 1.6 (Acrobat 5 - 8) - user and own
    '25900': ('fields', 'lower'),     # KNX IP Secure - Device Authentication Code
    '26000': ('fields', 'lower'),     # Mozilla key3.db
    '26100': ('fields', 'lower'),     # Mozilla key4.db
    '26500': ('fields', 'lower'),     # iPhone passcode (UID key + System Keybag)
    '26700': ('fields', 'lower'),     # SNMPv3 HMAC-SHA224-128
    '26800': ('fields', 'lower'),     # SNMPv3 HMAC-SHA256-192
    '26900': ('fields', 'lower'),     # SNMPv3 HMAC-SHA384-256
    '27300': ('fields', 'lower'),     # SNMPv3 HMAC-SHA512-384
    '27400': ('fields', 'lower'),     # VMware VMX (PBKDF2-HMAC-SHA1 + AES-256-CBC)
    '27500': ('fields', 'lower'),     # VirtualBox (PBKDF2-HMAC-SHA256 & AES-128-XTS
    '27600': ('fields', 'lower'),     # VirtualBox (PBKDF2-HMAC-SHA256 & AES-256-XTS
    '27700': ('fields', 'lower'),     # MultiBit Classic .wallet (scrypt)
    '28100': ('fields', 'lower'),     # Windows Hello PIN/Password
    '29200': ('fields', 'lower'),     # Radmin3
    '29311': ('fields', 'lower'),     # TrueCrypt RIPEMD160 + XTS 512 bit
    '29312': ('fields', 'lower'),     # TrueCrypt RIPEMD160 + XTS 1024 bit
    '29313': ('fields', 'lower'),     # TrueCrypt RIPEMD160 + XTS 1536 bit
    '29321': ('fields', 'lower'),     # TrueCrypt SHA512 + XTS 512 bit
    '29322': ('fields', 'lower'),     # TrueCrypt SHA512 + XTS 1024 bit
    '29323': ('fields', 'lower'),     # TrueCrypt SHA512 + XTS 1536 bit
    '29331': ('fields', 'lower'),     # TrueCrypt Whirlpool + XTS 512 bit
    '29332': ('fields', 'lower'),     # TrueCrypt Whirlpool + XTS 1024 bit
    '29333': ('fields', 'lower'),     # TrueCrypt Whirlpool + XTS 1536 bit
    '29341': ('fields', 'lower'),     # TrueCrypt RIPEMD160 + XTS 512 bit + boot-mod
    '29342': ('fields', 'lower'),     # TrueCrypt RIPEMD160 + XTS 1024 bit + boot-mo
    '29343': ('fields', 'lower'),     # TrueCrypt RIPEMD160 + XTS 1536 bit + boot-mo
    '29411': ('fields', 'lower'),     # VeraCrypt RIPEMD160 + XTS 512 bit
    '29412': ('fields', 'lower'),     # VeraCrypt RIPEMD160 + XTS 1024 bit
    '29413': ('fields', 'lower'),     # VeraCrypt RIPEMD160 + XTS 1536 bit
    '29421': ('fields', 'lower'),     # VeraCrypt SHA512 + XTS 512 bit
    '29422': ('fields', 'lower'),     # VeraCrypt SHA512 + XTS 1024 bit
    '29423': ('fields', 'lower'),     # VeraCrypt SHA512 + XTS 1536 bit
    '29431': ('fields', 'lower'),     # VeraCrypt Whirlpool + XTS 512 bit
    '29432': ('fields', 'lower'),     # VeraCrypt Whirlpool + XTS 1024 bit
    '29433': ('fields', 'lower'),     # VeraCrypt Whirlpool + XTS 1536 bit
    '29441': ('fields', 'lower'),     # VeraCrypt RIPEMD160 + XTS 512 bit + boot-mod
    '29442': ('fields', 'lower'),     # VeraCrypt RIPEMD160 + XTS 1024 bit + boot-mo
    '29443': ('fields', 'lower'),     # VeraCrypt RIPEMD160 + XTS 1536 bit + boot-mo
    '29451': ('fields', 'lower'),     # VeraCrypt SHA256 + XTS 512 bit
    '29452': ('fields', 'lower'),     # VeraCrypt SHA256 + XTS 1024 bit
    '29453': ('fields', 'lower'),     # VeraCrypt SHA256 + XTS 1536 bit
    '29461': ('fields', 'lower'),     # VeraCrypt SHA256 + XTS 512 bit + boot-mode
    '29462': ('fields', 'lower'),     # VeraCrypt SHA256 + XTS 1024 bit + boot-mode
    '29463': ('fields', 'lower'),     # VeraCrypt SHA256 + XTS 1536 bit + boot-mode
    '29471': ('fields', 'lower'),     # VeraCrypt Streebog-512 + XTS 512 bit
    '29472': ('fields', 'lower'),     # VeraCrypt Streebog-512 + XTS 1024 bit
    '29473': ('fields', 'lower'),     # VeraCrypt Streebog-512 + XTS 1536 bit
    '29481': ('fields', 'lower'),     # VeraCrypt Streebog-512 + XTS 512 bit + boot-
    '29482': ('fields', 'lower'),     # VeraCrypt Streebog-512 + XTS 1024 bit + boot
    '29483': ('fields', 'lower'),     # VeraCrypt Streebog-512 + XTS 1536 bit + boot
    '29511': ('fields', 'lower'),     # LUKS v1 SHA-1 + AES
    '29512': ('fields', 'lower'),     # LUKS v1 SHA-1 + Serpent
    '29513': ('fields', 'lower'),     # LUKS v1 SHA-1 + Twofish
    '29521': ('fields', 'lower'),     # LUKS v1 SHA-256 + AES
    '29522': ('fields', 'lower'),     # LUKS v1 SHA-256 + Serpent
    '29523': ('fields', 'lower'),     # LUKS v1 SHA-256 + Twofish
    '29531': ('fields', 'lower'),     # LUKS v1 SHA-512 + AES
    '29532': ('fields', 'lower'),     # LUKS v1 SHA-512 + Serpent
    '29533': ('fields', 'lower'),     # LUKS v1 SHA-512 + Twofish
    '29541': ('fields', 'lower'),     # LUKS v1 RIPEMD-160 + AES
    '29542': ('fields', 'lower'),     # LUKS v1 RIPEMD-160 + Serpent
    '29543': ('fields', 'lower'),     # LUKS v1 RIPEMD-160 + Twofish

    # the whole line folds, salt included (hashcat sets OPTS_TYPE_ST_LOWER)
    '121': ('line', 'lower'),         # SMF (Simple Machines Forum) > v1.1
    '1100': ('line', 'lower'),        # Domain Cached Credentials (DCC), MS Cache
}


# The pwdump select is the one hashfile-form choice list that isn't a constant --
# it offers NTLM only, and 1000 already appears in HASH_TYPE_CHOICES, so the
# reverse map below doesn't need it.
_NAME_CHOICE_LISTS = (
    HASH_TYPE_CHOICES,
    KERBEROS_HASH_TYPE_CHOICES,
    NETNTLM_HASH_TYPE_CHOICES,
    SHADOW_HASH_TYPE_CHOICES,
)


def hash_type_names(short=True):
    """Reverse-map hashcat modes -> friendly names, from the form's own choices.

    Keys are modes as ``str`` (the DB column is an Integer, so callers coerce).
    Derived from the choice lists rather than a second hand-kept table, so the
    names shown in the UI can never drift from the ones offered at import.

    ``short=True`` (the default) truncates at the first ``,`` or ``/`` for
    badge-sized labels -- the historical behaviour of the per-blueprint copies
    this replaces. That truncation collapses whole families to one word
    ("Kerberos 5" for 13100, 18200 and 19700 alike), so anything listing several
    modes side by side wants ``short=False``, which keeps hashcat's full
    description and only strips the redundant ``(mode) `` prefix.

    Modes hashview deliberately doesn't offer (LM/3000) are absent; callers fall
    back to the bare mode number.
    """
    names = {}
    for choices in _NAME_CHOICE_LISTS:
        for value, label in choices:
            if value is None or not str(value).isdigit() or str(value) in names:
                continue
            name = label.split(') ', 1)[1] if ') ' in label else label
            if short:
                name = name.split(' / ')[0].split(',')[0]
            names[str(value)] = name.strip()
    return names
