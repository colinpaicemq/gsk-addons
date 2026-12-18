#pragma options(test)
//#pragma debug(level(9))
/*Include standard libraries */
   #include <stdio.h>
   #include <stdlib.h>
   #include <string.h>
   #include <stdarg.h>
   #include <gskcms.h>
   #include <printhex.h>

   #include <printASN2.h>
  //  #include <utilities.h>
   #include <ctest.h>
//#define GSK_ERROR(rc,function) if (rc == 0) printf(#function "OK\n"); \
// else (printf("%d " #function "%8.8x %s\n",  __LINE__,rc, gsk_strerror(rc));) 
   gsk_handle hRing;
   int   num_records;
   gsk_status rc ;
   gskdb_record * ringRecord;
   void printRecord(gskdb_record *);
   gskdb_record * AMS2 = 0;
   gskdb_record * AMSX = 0;
 #include <verifycertificate.h>
 #include <signit.h>
 #include <unsign.h>
 int byName()
 {
   gsk_status rc;
   x509_name name;

   rc = gsk_dn_to_name (                   
    "CN=COLIN,O=AMS,C=TEST ", // const char *                dn,           
    &name //x509_name *                 name);        
   );                                           
 }  

int main( int argc, char *argv??(??))
{
    char * ringName = "COLIN/drq.ams.keyring" ;
    rc =  gsk_open_keyring(ringName, & hRing, &num_records);
    printf("gsk_open_keyring rc %i. %i records\n",rc,num_records);

    if (rc != 0) return rc;
    int iCert;
    for (iCert = 1; iCert <= num_records;iCert ++)
    {
      printf("\nCertificate number %i\n",iCert);
      rc =  gsk_get_record_by_index (
         hRing,
         iCert,
         &ringRecord);

      printf("gsk_get_record_by_index  %8.8x %i.\n",rc,rc);
      if (rc !=0 )
         printf("gsk_get_record_by_index %s\n", gsk_strerror(rc));
      if (rc != 0 ) return rc;
      printRecord(ringRecord);
                                                                    
    }
}

   void printRecord(gskdb_record * ringRecord)
   {
      printf("Type %u ",ringRecord -> recordType);
      printf("Label %s\n",ringRecord -> recordLabel);
      printf("Flags %2.2x\n",ringRecord -> recordFLags);
      if (memcmp(ringRecord -> recordLabel,"AMS2",4))
       AMS2 = ringRecord;

      if (memcmp(ringRecord -> recordLabel,"AMSX",4))
       AMSX = ringRecord; 
      x509_certificate  pCert;
      pCert = ringRecord -> u.certificate;

     pkcs_certificate pc; 
     pc.type =   pkcs_certtype_certificate ;
     pc.u.certificate = ringRecord -> u.certificate;
     gsk_status s;
     gsk_buffer oo;
     int cms = 1;
     s = gsk_encode_signer_identifier( 
        cms, //                   cms_version, 
        & pc, // *          signer_certificate, 
        &oo ); //              stream); 
      if (s > 0 )
         printf("gsk_encode_signer_identifier %8.8x %i %s\n",s,s,gsk_strerror(s));
      if (s == 0)
      {
         printf("signed id\n");
         printHex(stdout,oo.data,oo.length);
      }


      x509_tbs_certificate  ptbsCertificate;
      // gsk_buffer buf;
      ptbsCertificate = pCert.  tbsCertificate;

     printf("TBSCERT\n");
        printHex(stdout,&ptbsCertificate, 128);

     x509_extensions * pXE;
     pXE = & ptbsCertificate. extensions;


      int i;
      char keyUsage;

      keyUsage = 0;
      x509_extension * x;
      x = pXE -> extensions;
      printf("extension\n");
      //printHex(stdout,x,32);
      for (i  = 0;i < pXE -> count; i ++)
      {
         int rc = 0;
         int v = pXE -> extensions[i].type;
         printf("\nextension number %i value %i ",i,v);
         if (v == x509_ext_keyUsage  )
         {
            printf("x509_ext_keyUsage: ");
            // printHex(stdout,pXE ->  extensions[i].value.data,pXE ->  extensions[i].value.length);
            memcpy(&keyUsage,pXE ->  extensions[i].value.data,1); // save the value
            // keyUsage = (char) * pXE ->  extensions[i].value.data;
            // # int ikeyUsage = keyUsage;
            // printf("iKeysuage %2.2x\n", keyUsage);
            // https://www.rfc-editor.org/rfc/rfc5280.txt
            if ( keyUsage & 0x80) printf("Digital Signature, ");
            if ( keyUsage & 0x40) printf("Non Repudiation,");
            if ( keyUsage & 0x20) printf("Key Encipherment, ");
            if ( keyUsage & 0x10) printf("Data Encipherphement, ");
            if ( keyUsage & 0x08) printf("KeyCertSign, ");
            if ( keyUsage & 0x04) printf("CrlSign, ");
            if ( keyUsage & 0x02) printf("EncipherOnly, ");
            if ( keyUsage & 0x01) printf("DecipherOnly, ");
            printf("\n");
            if (keyUsage & 0xf0 == 0xf0) rc = 1;
         }
         else
         if( v == x509_ext_subjectKeyIdentifier )
         {
            printf("x509_ext_subjectKeyIdentifier\n");
            // printHex(stdout,&pXE -> extensions[i],20);
            //printHex(stdout,&pXE ->  extensions[i].value,8);
            char * pData = (char * ) pXE ->  extensions[i].value.data;
            if (*pData   == 0x04) // asn 1 encoding
            //{
            //  int length =  *(pData+1);
            //   printHex(stdout,pData + 2, length);
            printHexLine(pData + 2, length);
            }
            else
            {
               printf("Not ANS.1 encoded");
               printHex(stdout, pXE ->  extensions[i].value.data,pXE ->  extensions[i].value.length );
            }
         }
         #ifdef tempdel
         else
         if (v == x509_ext_authorityKeyIdentifier )
           print_authorityKeyIdentifier(&pXE ->  extensions[i]);

           else
            printHex(stdout, pXE ->  extensions[i].value.data,pXE ->  extensions[i].value.length );
         #endif
         verifycertificate(& pCert);

    } // printcert

    signit();
}



