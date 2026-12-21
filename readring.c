#pragma options(test)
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
   printf("BYNAME.....................\n");

   rc = gsk_dn_to_name (                   
         "CN=COLIN,O=AMS,C=TEST ", // const char *                dn,           
          &name //x509_name *                 name);        
         ); 

    if (rc > 0 )
    {
         printf("gsk_dn_to_name %8.8x %i %s\n",rc,rc,gsk_strerror(rc));
         return 8;

    }
    int count;
    gskdb_record ** r2;
    // gskdb_record * ringRecord[1];
    //  r = & ringRecord[0];

    rc  = gsk_get_record_by_subject (                                  
            hRing, //                 db_handle,                              
            &name,//  x509_name *                 name,                                   
            &count,//  *                       num_records,                            
            &r2); //          records); 
            
   
   if (rc > 0 )
   {
         printf("gsk_get_record_by_subject  %8.8x %i %s\n",rc,rc,gsk_strerror(rc));
         return 8;
   }
   printf("BYNAME COUNT %d\n",count);
   gskdb_record * r1;
   
   // r = & ringRecord[0];
   int j;
   r1 = * r2; 
   for (j = 0;j< count;j++)
   {   
      
      printf("Print record %d\n",j); 
      // printHex(stdout,r1,sizeof(gskdb_record));
      printRecord(r1);
      printCertInfo(& r1-> u.certificate) ;
      r2 ++;
      r1 = * r2;    
   }
   return 0; 
}  

int main( 
     //   int argc, char *argv??(??)
       )
{
    char * ringName = "COLIN/drq.ams.keyring" ;
    rc =  gsk_open_keyring(ringName, & hRing, &num_records);
    printf("gsk_open_keyring rc %i. %i records\n",rc,num_records);

    if (rc != 0) return rc;

   byName();
   return 0; 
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
      printCertInfo(& ringRecord -> u.certificate) ; 
      // printRecord(ringRecord);
                                                                    
    }
}



