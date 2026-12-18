//  Various print utilities
#ifndef PRINTUTILITIES_INCLUDE
#define PRINTUTILITIES_INCLUDE



char * blanks = "                                             ";

// ifcase() macro used to create the description from the enum.
// ifcase(abc) produces
//    case abc: v = "abc"; break;  
#define ifcase(value) case value: v = #value; break;

// create a hex string from the input and truncate if needed
char * hexof(char * in, int length, char * out)
{
        int i; // input iterator
        int o; // where in the output buffer
        char chigh;
        char clow;
        char hex[16] = "0123456789ABCDEF";
        int mylength = length;
        if (length > 32)
           mylength = 32; 
        
        o = 0; // the start   
            
        for (i = 0;i < mylength;i++)
        {
            chigh = in[i]>>4; // get the top nibble
            out[o] = hex[chigh];
            o += 1;
            clow =  in[i]& 0x0f; // get the bottom nibble
            //clow =  in[i]& 0x0f; // get the bottom nibble
            out[o] = hex[clow];
            o += 1;
            if (i % 4 == 3) 
                {
                  out[o] = ' ';       
                    o += 1;
                }
        }
        out[o] = 0; // end the string
        if (i >= 32)
           memcpy(&out[o],"...",4);

        return out;
}

char * A2E(char * b,int l)
{
   char ascii_tab[256] = ASCII_STRING ; 
   char * p = (char * ) b;
   for (int i = 0; i< l; i++ )
   {
        * (p + i)   = ascii_tab[ *( p+ i)];
   }
    return b;
}

#include <printder.h>
#include <printex.h> 





//    void print_ascii(gsk_buffer b,int n)
//    {
//        char ascii_tab[256] = ASCII_STRING ; 
//        char * p = (char * ) b.data;
//        for (int i = 0; i< b.length; i++ )
//        {
//            * (p + i)   = ascii_tab[ *( p+ i)];
//       }
//      printf("%*.*s Asciistring . %*.*s\n",
//            n,n,blanks,
//            b.length,b.length,b.data);
//        // printf("%*.*s\n",b->length,b->length,b ->data);
//    }

//    long long get_serial(gsk_buffer b)
//    {
//    char longChar[8];
//    long long ll; 
//    int lData = b.length  ;
//    memset(&longChar[0],0,8); // clear it
//    memcpy(&longChar[8-lData],
//                b.data, 
//               lData
//            ); 
//       
//    memcpy(&ll,&longChar,8); 
//   return ll;
//    }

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

void print_certs(pkcs_certificates * pcs)
{
  // pkcs_certificate has a count and array of certs
  // iterate over them all
  int i;
  pkcs_certificate * pc = & pcs-> certificates[0];

  for (i = 1; i <= pcs-> count;i++)
  {
    printf("Certificate %i\n",i);
    printf("==========\n");
    print_cert(pc);
    pc ++;
    printf(" \n");
  }  
                  
}



#endif 