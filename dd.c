#pragma runopts(POSIX(ON)) 
#include <gskcms.h> 
#include <stdio.h> 
#include <stdlib.h> 
#include <string.h> 
#include <errno.h> 
#pragma linkage(CSVAPF,OS) 
int  CSVAPF(char *,char *, int *,int*); 
int main(int argc, char * argv[]) { 
gsk_handle env_handle; 
int rc; 
/* create the SSL environment */ 
rc = gsk_environment_open(&env_handle); 
if (rc != 0) printf(" gsk_environment_open %i %s\n",rc, 
  gsk_strerror(rc)); 
gsk_status gskrc; 
/* 
gskrc= gsk_attribute_set_buffer(env_handle, GSK_KEYRING_FILE, 
   "START1/drq.ams.keyring",0) 
if (gskrc != 0) printf("GSK_KEYRING_FILE     %s\n", 
  gsk_strerror(gskrc)); 
*/ 
rc = gsk_environment_init(env_handle); 
if (rc != 0) printf("gsk_environment_init %i %s\n",rc, 
  gsk_strerror(rc)); 
gsk_handle handle ; 
int        count = 0; 
gskrc=  gsk_open_keyring ("START1/drq.ams.keyring", 
    &handle, 
    &count ); 
if (gskrc != 0) printf("gsk_open_keyring     %s\n", 
  gsk_strerror(gskrc)); 
printf("count of certificates %i\n",count); 
x509_name  x509_name; 
char * pName =  "CN=COLIN,O=SSS"; 
gskrc =  gsk_dn_to_name ( 
   gskrc =  gsk_dn_to_name ( 
   pName           , 
   &x509_name); 
gskdb_record ** pRecord=0; 
gskrc =    gsk_get_record_by_subject ( 
   handle, 
   &x509_name, 
   & count, 
   &pRecord); 
if (gskrc != 0) printf("gsk_get_record_by_subject %s", 
  gsk_strerror(gskrc)); 
    printf("Count of %s found %i\n",pName,count); 
    if (count > 0) 
    { 
      gskdb_record *p; 
      p = pRecord[0]; 
      printf("Record type %8.8x\n",p->  recordType); 
      printf("Version  %i\n", 
      p-> u.certificate.tbsCertificate.version); 
      char * pIssuer; 
      gskrc =  gsk_name_to_dn ( 
          & p-> u.certificate.tbsCertificate.issuer, 
           &pIssuer); 
      if (gskrc != 0) printf("gsk_name_to_dn            %s", 
        gsk_strerror(gskrc)); 
                                                                                                    
     printf("Issuer %s\n",pIssuer); 
      gskrc =  gsk_name_to_dn ( 
          & p-> u.certificate.tbsCertificate.subject, 
           &pIssuer); 
      if (gskrc != 0) printf("gsk_name_to_dn subject    %s", 
        gsk_strerror(gskrc)); 
    gsk_time_format   time_format = 0; // routine sets this 
     printf("Subject%s\n",pIssuer); 
     gsk_format_time ( 
        & p-> u.certificate.tbsCertificate.validity.notBefore, 
        & time_format, 
                  &pIssuer     ); 
     char * q; 
     q = pIssuer; 
     printf("Not before %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s\n", 
     q,q+2,q+4,q+6,q+8,q+10); 
     gsk_format_time ( 
        & p-> u.certificate.tbsCertificate.validity.notAfter, 
        & time_format, 
          &pIssuer     ); 
     q = pIssuer; 
     printf("Not after  %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s\n", 
     q,q+2,q+4,q+6,q+8,q+10); 
    } 
 return; 
} 