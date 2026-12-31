// #pragma options(test)
//#pragma debug(level(9))
/*Include standard libraries */
   #include <stdio.h>
   #include <stdlib.h>
   #include <string.h>
   #include <stdarg.h>
   #include <gskcms.h>
   #include <gskssl.h>
   #include <printhex.h>
   #include <utilities.h>
   #include <printRecord.h>
   #include <ctest.h>
//#define GSK_ERROR(rc,function) if (rc == 0) printf(#function "OK\n"); \
// else (printf("%d " #function "%8.8x %s\n",  __LINE__,rc, gsk_strerror(rc));) 
int read_encrypted(pkcs_cert_keys keys, pkcs_content_info content_info );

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
   int num_records;

   gskdb_record * ringRecord; 
   char * ringName = "COLIN/drq.ams.keyring" ;
   rc =  gsk_open_keyring(ringName, & hRing, &num_records);
   if ( rc != 0 ) 
   {   
     printf("%d gsk_open_keyring %d %8.8x %s\n",__LINE__,
        rc,rc,gsk_strerror(rc)); 
      return 0;  
   } 
   printf("gsk_open_keyring rc %i. %i records\n",rc,num_records);
   //hRingl = hRing;
   //printHex(stdout,hRing,32);

   //gskdb_record * ringRecord[num_records];
   //pkcs_certificate p_certificate[num_records];
   //pkcs_cert_key certKeys[num_records]; 
   int iCert;
   pkcs_certificate pc; // [num_records]; 
   pkcs_cert_key cert_key ;  //[num_records];
   pkcs_cert_keys cert_keys;
  
   int  dataType;
   int cms;
   dataType = isDataType(&input,& cms);
   // printf("????isDatatype %d\n",dataType);
   if (dataType == 0)
   {
      printf("Unexpected data record type %d\n",dataType);
      return 8;
   }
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
      // int i;


      // i = iCert -1; // because keyringstarts at 1
      pc.type =   pkcs_certtype_certificate ;
      pc.u.certificate = ringRecord -> u.certificate;
      cert_key.certificate = pc;
      cert_key.privateKey = ringRecord -> privateKey ;
      
      cert_keys.count = 1;  // num_records;
      cert_keys.certKeys = &  cert_key; // &cert_key[0]; // &keys[0];
      if (dataType == pkcs_content_envelopedData ) 
      {
         rc = read_encrypted(cert_keys, content_info );
         pkcs_certificates certificates;
         certificates.count = 1;
         certificates.certificates = & pc; 
         verifycertificate(hRing,& pc.u.certificate);
         printRingInfo(ringRecord);
         if (rc == 0x03353033) continue; // the certificate did not unlock the data
         // char buffer[1000];
      }
      printCertInfo(& ringRecord -> u.certificate) ; 
      // printCertInfo(& ringRecord -> u.certificate) ;
    } 
    return 0;  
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
