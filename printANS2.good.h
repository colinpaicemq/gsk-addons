
#include <gskcms.h>
// #include <gsktypes.h>
void printCertInfo(pkcs_certificates certs);  
int printASN(char *  inData, int lData, int inIndent)
{   
  char  * datatype [] = {"unknown",
                      "data",                   
                      "signedData",             
                      "envelopedData",          
                      "signedAndEnvelopedData",
                      "digestedData",           
                      "encryptedData"};          
    

   gsk_status rc;
   pkcs_certificates      msg_certificates;
   pkcs_certificates      signer_certificates;
   gsk_buffer in;
   in.data = inData;
   in.length = lData;
   gsk_boolean   used_local;
   gsk_buffer output;
   pkcs_content_info content_info;

   rc =gsk_read_content_msg(
        & in,
        & content_info );

   printf("%d gsk_read_signed_data_msg %d %8.8x %s\n"
      ,__LINE__,rc,rc,gsk_strerror(rc)); 
  
  printf("content type %d %s\n", content_info.type,
      datatype[content_info.type]);

  rc= gsk_read_signed_data_msg( 
    NULL, // &local_certificates, 
    &in ,
    & used_local, 
    & msg_certificates, 
    & signer_certificates , //     signer_certificates, 
    & output);
    printf("%d gsk_read_signed_data_msg %d %8.8x %s\n"
      ,__LINE__,rc,rc,gsk_strerror(rc));
    if (rc == 0)
    {
     //printHex(stdout,output.data,output.length); 
     printf("Certificates in the message\n");
     printCertInfo( msg_certificates);
      printf("Signed by \n");
     printCertInfo( signer_certificates);
    } 
  } 
 
void printCertInfo(pkcs_certificates  certs)
{

  // format the certificate
  // convert to from record to a structure using decode...
  gsk_status gskrc;
  //gsk_buffer cert;
  //cert.length=   parmlist.certificate_length;
  //cert.data  =   bparmlist.certificate;
  x509_certificate * px509;
 
  int i;
  pkcs_certificate * ppkcs_cert ;
  ppkcs_cert = certs.certificates; // the first one
  for (i = 0; i< certs.count;i++)

  {
    px509 = & ppkcs_cert -> u.certificate;

    // extract the subject, create record for Linked list and print it
    char * pName;
    pName   = "Unknown";
    gskrc =  gsk_name_to_dn (
              & px509 -> tbsCertificate.subject,
              &pName);
    if (gskrc != 0)
      printf("Subject gsk_name_to_dn  %s",  gsk_strerror(gskrc));
    printf("Subjects Name:%s\n",pName);
    // fprintf(fCerts,"    Subject %s\n",&subject[0]);
    gsk_free_string(pName);

    // extract the issuer, create record for Linked list and print it
    pName   = "Unknown";
    gskrc =  gsk_name_to_dn (
          & px509 -> tbsCertificate.issuer,
          &pName);
    if (gskrc != 0)
      printf("Issuer gsk_name_to_dn  %s",  gsk_strerror(gskrc));
    printf("Issuers Name:%s\n",pName);  
    gsk_free_string(pName);

    // check to see if it is self signed
   //if (strcmp(issuer,subject) == 0)
   // printf(" Self signed\n");

    // extract the not-before, and not-after dates
    char * b;
    char * a;
    gsk_time_format time_format ; // routine sets this to type of value
    gsk_format_time (
        & px509 -> tbsCertificate.validity.notBefore,
        & time_format,
        &b        );
    gsk_format_time (
        & px509 -> tbsCertificate.validity.notAfter,
        & time_format,
        &a           );
    // print warning  if has or soon will expire
    printf("Valid date range"
                      " %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s "
                      "to %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s\n",
                        b,   b+2,  b+4,   b+6,  b+8,  b+10,
                        a,   a+2,  a+4,   a+6,  a+8,  a+10);
   
    gsk_free_string(b);  // must free it once used

    gsk_free_string(a);  // must free it once used

    // gsk_free_certificate(&x509);
    ppkcs_cert  ++ ;// do the next one 
  }
return;
}  