// #pragma options(test)
//#pragma debug(level(9))
/*Include standard libraries */
   #include <stdio.h>
   #include <stdlib.h>
   #include <string.h>
   #include <stdarg.h>
   #include <gskcms.h>
   #include <printhex.h>
   #include <utilities.h>
   #include <printRecord.h>
   #include <ctest.h>
//#define GSK_ERROR(rc,function) if (rc == 0) printf(#function "OK\n"); \
// else (printf("%d " #function "%8.8x %s\n",  __LINE__,rc, gsk_strerror(rc));) 
int read_encrypted(pkcs_cert_keys keys, pkcs_content_info content_info );

int  readr( char * data, int length)
// int main( int argc, char *argv??(??))
{
   gsk_status rc ;
   gsk_buffer  input;
   input.data = data;
   input.length = length;
      //
   // Convert the input data to content_info
   //
   pkcs_content_info content_info;

   rc = gsk_read_content_msg (                  
     &input ,//               stream,            
     & content_info); //pkcs_content_info *         content_info);     
   
   if ( rc != 0 ) 
   {   
      printf("%d gsk_read_content_msg  %d %8.8x %s\n",__LINE__,
      rc,rc,gsk_strerror(rc)); 
      return rc;
   }

   gsk_handle hRing;
   int   num_records;

   gskdb_record * ringRecord; 
   char * ringName = "COLIN/drq.ams.keyring" ;
   rc =  gsk_open_keyring(ringName, & hRing, &num_records);
   if ( rc != 0 ) 
   {   
     printf("%d gsk_open_keyring %d %8.8x %s\n",__LINE__,
        rc,rc,gsk_strerror(rc)); 
      return;  
   } 
   printf("gsk_open_keyring rc %i. %i records\n",rc,num_records);
   //hRingl = hRing;
   //printHex(stdout,hRing,32);
/*
   typedef struct _pkcs_cert_keys {               
    int                         count;         
    pkcs_cert_key *             certKeys;      
} pkcs_cert_keys;      

typedef struct _pkcs_cert_key {                 
    pkcs_certificate            certificate;    
    pkcs_private_key_info       privateKey;     
    gsk_octet                   rsvd[16];       
} pkcs_cert_key; 
 
typedef struct _pkcs_certificate {                      
    pkcs_certificate_type       type;                   
    union {                                             
        x509_certificate        certificate;            
        pkcs_ext_certificate    extendedCertificate;    
    } u;                                                
    gsk_octet                   rsvd[16];               
} pkcs_certificate;                                     

typedef struct _gskdb_record {                             
    gskdb_record_type           recordType;                
    gsk_octet                   recordFlags;               
    gsk_octet                   rsvd_1[1];                 
    gsk_int32                   recordId;                  
    gsk_int32                   issuerRecordId;            
    char *                      recordLabel;               
    union {                                                
        x509_certificate        certificate;      <<<<<<<<<<<<<<<<<<<<<<<<<<<<          
        pkcs_cert_request       request;                   
    } u;                                                   
    pkcs_private_key_info       privateKey;       <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<         
    gsk_octet                   rsvd_2[16];                
} gskdb_record;                                            
                                                           

*/
   //gskdb_record * ringRecord[num_records];
   //pkcs_certificate p_certificate[num_records];
   pkcs_cert_key certKeys[num_records]; 
   int iCert;
   pkcs_certificate pc; // [num_records]; 
   pkcs_cert_key cert_key ;  //[num_records];
   pkcs_cert_keys cert_keys;

   
   for (iCert = 1; iCert <= num_records;iCert ++) // starts at 1
   {
      printf("\nCertificate number %i\n",iCert);
      rc =  gsk_get_record_by_index (
         hRing,
         iCert,
         &ringRecord);
      if ( rc != 0    ) 
      {   
         printf("%d gsk_get_record_by_index  %d %8.8bbx %s\n",__LINE__,
         rc,rc,gsk_strerror(rc)); 
         return rc;
      }
      int i;


      i = iCert -1; // because keyringstarts at 1
      pc.type =   pkcs_certtype_certificate ;
      pc.u.certificate = ringRecord -> u.certificate;
      cert_key.certificate = pc;
      cert_key.privateKey = ringRecord -> privateKey ;
      
      cert_keys.count = 1;  // num_records;
      cert_keys.certKeys = &  cert_key; // &cert_key[0]; // &keys[0]; 
      rc = read_encrypted(cert_keys, content_info );
      // printf("After read encrypted %8.8x\n",rc);
      //hRingl = hRing;

      //printf("zzzzHring3 %d %8.8x\n",hRing,hRing);
      //printHex(stdout,hRing,4);
      //long ll = (long) hRing;
      //memcpy(&ll,&hRing,4);

  pkcs_certificates certificates;
  certificates.count = 1;
  certificates.certificates = & pc; 
  // printf("readr !! %d %8.8x\n",hRing,hRing);
  // printHex(stdout,hRing,4);
  #ifdef no  
  gskdb_data_source dataSource;
  dataSource.type = gskdb_source_key_database ; // keyring 
  dataSource.flags = 0;
  dataSource.u.handle  = hRing;


//  dataSource.type = gskdb_source_trusted_certs ;
//  dataSource.flags = 0;
//  dataSource.u.certs  = certificates;
  
  gskdb_data_sources  dataSources;
  dataSources.count = 1;
  dataSources.sources = & dataSource;

  gsk_int32 issuerRecordId;


  rc = gsk_validate_certificate_mode (
    & dataSources,
    &pc.u.certificate,
    0, // accept root
    & issuerRecordId, // issuer id
    GSKCMS_CERT_VALIDATION_MODE_ANY,
    0); 

  // if (rc != 0)
   printf("gsk_validate_certificate_mode %s %d %8.8x %s\n",
  __FILE__,__LINE__,
    rc, gsk_strerror(rc));


 #endif 

verifycertificate(hRing,& pc.u.certificate);

      //printf("yyyyHrin 3 %d %8.8x\n",hRing,hRing);
      printRecord(ringRecord);
      if (rc == 0x03353033) continue; // the certificate did not unlock the data
      char buffer[1000];
      rc = getCertSubject(& ringRecord -> u.certificate, &buffer[0],sizeof(buffer));
      printf("---- subject  return code %d data %s\n",rc,buffer);
   
      rc = getCertIssuer(& ringRecord -> u.certificate, &buffer[0],sizeof(buffer));
      printf("---- issuer return code %d data %s\n",rc,buffer);

      rc = getCertSerial(& ringRecord -> u.certificate, &buffer[0],sizeof(buffer));
      
      printf("---- Serial number  return code %d data %s\n",rc,buffer);

      rc =  getCertFromDate(& ringRecord -> u.certificate, &buffer[0],sizeof(buffer));
      printf("--- from data %s\n",buffer);

      rc =  getCertToDate(& ringRecord -> u.certificate, &buffer[0],sizeof(buffer));
      printf("--- to data %s\n",buffer);

      rc = getCertAlgorithm(& ringRecord -> u.certificate, &buffer[0],sizeof(buffer));
      printf("---Cert algorithm %s\n",buffer);
      char * label;

      printf(">>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>Get extension\n\n\n");
      int iExt;
      for (iExt= 0;;iExt++)
      {
         rc = getExtension(iExt,&ringRecord -> u.certificate, &label, &buffer[0], sizeof(buffer));
         if (rc > 0 ) break;/// no more
            printf(".... extensions  %d %s %s\n",i,  label,buffer);      
      }

       printCertInfo(& ringRecord -> u.certificate) ;
      if (cert_key.privateKey.privateKey.length == 0)
            printf("There is no private key visible to this userid\n");
      else
            printf("The private key is visible to this userid\n");
      printf("\n"); // dividing blank line 

   }   
}
int read_encrypted(pkcs_cert_keys cert_keys, pkcs_content_info content_info )
{
   gsk_status rc ;
   gsk_size  key_size;
   gsk_process_option po = {0,0,0,0}; // enforce key has ensigning attributes
   //keys.count = 1;
   //printf("Keys %8.8x\n",cert_keys.certKeys[0] -> certificate.type );
   //  gsk_read_enveloped_data_content_extended
   /*
   gsk_status gsk_read_enveloped_data_content_extended (     
    gsk_process_option          process_option,           
    pkcs_cert_keys *            recipient_keys,           
    pkcs_content_info *         content_info,             
    x509_algorithm_type *       encryption_algorithm,     
    gsk_size *                  key_size,                 
    pkcs_content_info *         content_data); 
  */     
   x509_algorithm_type       encryption_algorithm;  
   pkcs_content_info         output_content_data;
   rc = gsk_read_enveloped_data_content_extended (   
         po,              
         &cert_keys, // keys,       //pkcs_cert_keys *        recipient_keys,  
         &content_info, // pkcs_content_info *         content_info,               
         &encryption_algorithm,  //          
         &key_size,       //gsk_size *              key_size,                       
         &output_content_data ) ; //  pkcs_content_info *         content_data; 
   if ( rc != 0    ) 
   {   
      printf("%d gsk_read_enveloped_data_content_extended  %d %8.8x %s\n",__LINE__,
      rc,rc,gsk_strerror(rc)); 
      return rc;
   }
   printf("After gsk_read_enveloped_data_content_extended %8.8x\n",rc);
   printf("Key size %d\n",key_size);
   print_x509_algorithm_type(encryption_algorithm,1);
   return 0;
}        
