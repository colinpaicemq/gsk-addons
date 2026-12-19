# Functions used in the GSK Add ons

## utilities.h

checkAndGetNext(type,a,b) : check the byte at a is of type, gets the length in b, and updates a to past the length field


 ### get a hex string into a buffer from data
 bufferHexLine(char * p, int lData,char * buffer,int lBuffer)

 ### get length and point to the data

 char * getLength(char * pInData, int * iLength)
 
 pInData points to a length field.   The length is returned in iLength

 it returns the data after the length

 ### get the value of an integer field
  char * getInteger(char * pInData, int * value)
  p Indata points just past the field type, at the length
  It returns the integer value back
  it returns the character after the length+data

### check the field type, get it's length and return pointer to the data

char * getLength2(char type,char * fileName, int line, char * pInData, int * iLength, char * sType)
- type is the hex field 
- filename from __FILE__
- line is from __LINE__ in the __FILE__ (eg from a macro)
- pData points to the field.
- ilength is returned the length of the data field
- sType is the character representation of type eg "SEQUENCE"

### prints user data in hex
char * getUserData(char * pInData )
- pIndata points past the type
- calculate the length of the data
- print it in hex
return the address of the field after the data

### Lookup an OID and get back the string interpretation
- In OIDS.h is a list of strings numbers and their interpretation
eg {"1.2.840.113549.1.7.2","Signed data"},

pass in "1.2.840.113549.1.7.2" and it returns "Signed data"


### get OID getOID(pData)
extracts the length of the data and prints in
returns the address past the data

### getCertAlgorithm

Pass in & certificate and get back the certificate signatureAlgorithm.type.

- &certificate
- &buffer
- length of buffer

### get a certificate data in printable format

getCertDate(gsk_timeval    *   pDate, char * pBuffer,int lOutput)

### getCertFromDate(x509_certificate *   pX509, char * pBuffer,int lBuffer)

### getCertToDate(x509_certificate *   pX509, char * pBuffer,int lBuffer)

### get the value of a subject or issuer in a certificate

getCertSI(x509_name  *   pX509_name, char * pBuffer,int lOutput)

### get the hex string of the serial from a certificate 

getCertSerial(x509_certificate *   pX509, char * pBuffer,int lBuffer)

### getCertSubject(x509_certificate *   pX509, char * pBuffer,int lOutput)
{
    return getCertSI(& pX509 ->tbsCertificate.subject,pBuffer,lOutput);
}

###  getCertIssuer(x509_certificate *   pX509, char * pBuffer,int lOutput)

### void printCertInfo( x509_certificate *   pX509)
prints the parts of the certificate

### convert an inline certificate in a stream to x509 certificate and print it

void  getcert(char * pData, int length, char * title)

### pass in an algorithm type and get back a string equivilant

 getAlgorithmType (x509_algorithm_type ai)

### take a structure of certificates and print them
void print_certs(pkcs_certificates * pcs) 


### take an array of attribute signes and print indidivudals

print_gsk_attributes_signers(gsk_attributes_signers  * ass)
for each element it calls print individual attribute signer below


### print individual attribute signer

 print_gsk_attributes_signer( gsk_attributes_signer  * as)

### convert ASCII string to EBCDIC for printing A2E in place

A2E(char * b,int l)


## printExtensions


## printASN2.h
###  get_signer_identifier

decodes the data and returns the issuer DN + serial number

### messageDigest(char  * pIn)

- extract the message digest data from the input
- prints the OID string value
- returns the address after the data

