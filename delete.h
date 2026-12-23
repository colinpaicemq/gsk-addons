
#ifdef delete
void printCertInfo( x509_certificate *   pX509)
{
  gsk_status gskrc;
  // gsk_buffer cert;
  
  char * pIssuer;
  char * pName;
  printf("Serial:");
  printHexLine(pX509->tbsCertificate.serialNumber.data,pX509->tbsCertificate.serialNumber.length);
  pName   = "Unknown";
  gskrc =  gsk_name_to_dn (
             & pX509 ->tbsCertificate.subject,
             &pName);
  if (gskrc != 0)
     printf("Subject gsk_name_to_dn  %s",  gsk_strerror(gskrc));

  printf("    Subject %s\n",pName);

  pIssuer   = "Unknown";
  gskrc =  gsk_name_to_dn (
         & pX509 -> tbsCertificate.issuer,
         &pIssuer);
  if (gskrc != 0)
     printf("Issuer gsk_name_to_dn  %s",  gsk_strerror(gskrc));

  printf("    Issuer  %s\n",pIssuer);
 
  // check to see if it is self signed
  if (strcmp(pIssuer,pName) == 0)
    printf("    Self signed\n");
  gsk_free_string(pIssuer);
  gsk_free_string(pName);

  // extract the not-before, and not-after dates
  char * b;
  char * a;

  gsk_time_format time_format ; // routine sets this to type of value
  gsk_format_time (
      & pX509 -> tbsCertificate.validity.notBefore,
      & time_format,
      &b        );
   gsk_format_time (
      & pX509 ->  tbsCertificate.validity.notAfter,
      & time_format,
      &a           );

   printf("    Valid date range"
                     " %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s "
                     "to %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s\n",
                      b,   b+2,  b+4,   b+6,  b+8,  b+10,
                      a,   a+2,  a+4,   a+6,  a+8,  a+10);

   gsk_free_string(b);  // must free it once used

   gsk_free_string(a);  // must free it once used
   print_x509_algorithm_type(  pX509-> signatureAlgorithm.type, 1);// , indent 1
   //printf("    signatureAlgorithm: %d\n",
   //   pX509-> signatureAlgorithm.type);

   // gsk_free_certificate(&x509);
   // tbsCertificate
   print_extensions(&pX509 -> tbsCertificate.extensions);
return;
}  
#endif








 #ifdef delete
      // char * pData = pInData;
      char myBuffer[50];
      // char c;
      char * returned = & myBuffer[0];
      int printOffset = 0;
      // char * pNext;
      // pNext = pData;
      // int length;
      // c = * pData;
      char * pEnd;
      //  length = lData;
         //printf("Length %u\n",length);
         pEnd = pData + l;    
         int i1,i2;
         if  (( * pData) <= 39)
         {
            i1 = 0;i2 = *pData;
         }
         else if  (( * pData) <= 79)
         {
               i1 = 1;i2 = (*pData) - 40; 
         }
         else
         {
            i1 = 2;i2 = (*pData) - 80;        
         }
         printOffset += sprintf(myBuffer+printOffset,"%u.%u.\0",i1,i2);
         pData ++; 


         while (pData < pEnd)
         {
            int value = 0;
            
            while ( *pData > 127) //top bit is on
            {
            value +=( * pData) & 0x7f; 
            value = value * 128 ; /// shift it 
            pData ++;
            } 
            value += * pData;
            // printf("Value is %u\n",value);
            printOffset += sprintf(myBuffer+printOffset,"%u.\0",value);
            pData ++; 
            // printHex(stdout,buffer,printOffset);
         }
         * (myBuffer+printOffset-1) = 0; // remove the trailing ,

         int nOIDS;
         nOIDS = sizeof(OIDS)/sizeof(OIDS[0]);
         int iOIDS;
         for (iOIDS =0 ; iOIDS< nOIDS;iOIDS++)
         {
            if (strcmp(OIDS[iOIDS].value,myBuffer) == 0)
            {
               returned = OIDS[iOIDS].name;
               break;
            }
         } 
         // strncpy(buffer,myBuffer,sizeof(myBuffer));
         printf(">>> OID %s\n",returned);
   #endif


   #ifdef delete 
void print_cert(pkcs_certificate * pc )
{
    print_x509_algorithm_type(pc ->u.certificate. signatureAlgorithm
            .type,0);
    
    // Serial number
    char output[60];
     
 
    //printf("Serial number Hex     :%llx\n",ll);
    printf("Serial number Hex     :%s\n",hexof(
        pc ->u.certificate.tbsCertificate.serialNumber.data,
        pc ->u.certificate.tbsCertificate.serialNumber.length,
        &output[0])    );
    
    // get the subject and issuer names
    gsk_status gskrc; 
    //char  subject[130];   
    //char  issuer[130];     
    char * pName;   
                                                        
    pName   = "Unknown";                                                        
    gskrc =  gsk_name_to_dn (                                                   
            & pc ->u.certificate.tbsCertificate.subject,                                   
            &pName); 
                                                      
    if (gskrc != 0)                                                             
        printf("Subject gsk_name_to_dn  %s\n",  gsk_strerror(gskrc));              
    
    printf("Subject name          :%s\n",pName);
    gsk_free_string(pName);                                                     
                                                                                
    // extract the issuer,       
    pName   = "Unknown";                                                        
    gskrc =  gsk_name_to_dn (                                                   
        & pc ->u.certificate.tbsCertificate.issuer,                                        
        &pName);                                                             
    if (gskrc != 0)                                                             
        printf("Issuer gsk_name_to_dn  %s\n",  gsk_strerror(gskrc));               
    printf("Issuers name          :%s\n",pName); 
    gsk_free_string(pName); 
    
    // extract the valid times.
    char   buffer[18]; 
  
    printf("Not Before            :%s\n",
        ccpformattime ( 
            & pc ->u.certificate.tbsCertificate.validity.notBefore, 
            &buffer[0]     ) );

    printf("Not After             :%s\n",
        ccpformattime ( 
            & pc ->u.certificate.tbsCertificate.validity.notAfter, 
            &buffer[0] ));    

    print_x509_extensions(&pc ->u.certificate.tbsCertificate.extensions);

}

#endif
