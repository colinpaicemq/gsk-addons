// #pragma runopts(POSIX(ON)) 

#include <gskssl.h> 
#include <gskcms.h> 
#include <stdio.h> 
#include <stdlib.h> 
#include <string.h> 
#include <errno.h> 
#include <printhex.h>
// #include <print.h>
//#include <utilities.h>

// #include >readLaels.h>

// #include <printRecord.h>

int main(int argc, char * argv[]) { 
    // gsk_handle env_handle; 
    // int rc; 

    gsk_status gskrc; 

    gsk_handle hRing ; 
    int        count = 0; 
    //char * ring = "START1/TN3270";
    char * ring = "COLIN/drq.ams.keyring" ;
    printf("Open keyring %s\n",ring);
    gskrc=  gsk_open_keyring (ring, 
                &hRing, 
                &count ); 
    if (gskrc != 0)
    { printf("gsk_open_keyring     %s\n",  gsk_strerror(gskrc)); 
       return 8;
    }
    printf("Number of certs in the ring %i\n",count);


    char * default_label;
    gskrc = gsk_get_default_label(hRing,&default_label);
    
    if (gskrc == 0)
       printf("gsk_get_default_label %s\n",default_label);
    else printf("gsk_get_default_label error %s\n",gsk_strerror(gskrc));

    gskdb_record * pRecord = 0;
    gskrc =  gsk_get_record_by_label(hRing,default_label,&pRecord);   

    if (gskrc == 0)
       printf("gsk_get_record_by_label worked\n");
    else 
    {
        printf("gsk_get_record_by_label worked %s\n",gsk_strerror(gskrc));
        return 8;
    }   
    gskdb_record * pRecord384 = 0; 
    int index = 7;
    gskrc =  gsk_get_record_by_index(hRing,index,&pRecord384);  
    if (gskrc == 0)
       printf("gsk_get_record_by_index %0\n",index);
    else 
    {
        printf("gsk_get_record_by_index %d failed %s\n",index,gsk_strerror(gskrc));
        return 8;
    }   
    // gskdb_record_type  rt;
    // printf("Sizeof gskdb_record_type %i\n",sizeof(gskdb_record_type));

    #include <encrypt.h>

    gskrc = gsk_close_database(&hRing); 

    return 0 ;
}
