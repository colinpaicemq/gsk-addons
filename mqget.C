// C program to act as a simple MQ server.
// It reads messages from a queue, and puts a reply to the replyto queue in the message
//
// MIT License
//
// Copyright (c) 2019 Stromness Software Solutions.
//
//Permission is hereby granted, free of charge, to any person obtaining a copy
//of this software and associated documentation files (the "Software"), to deal
//in the Software without restriction, including without limitation the right
//to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//copies of the Software, and to permit persons to whom the Software is
//furnished to do so, subject to the following conditions:
//
//The above copyright notice and this permission notice shall be included in all
//copies or substantial portions of the Software.
//
//THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//SOFTWARE.
//
//* Contributors:
//*   Colin Paice - Initial Contribution

#ifdef __cplusplus
#include <iostream>
#include <ios>
#include <iomanip>
#endif
//#pragma csect (CODE,"SERVER")
//#pragma csect (STATIC,"SERVERS")

//#define _XOPEN_SOURCE_EXTENDED 1
//#undef _ALL_SOURCE
#include "stddef.h"
#ifdef no
// #ifdef __cplusplus 

#include <sys/time>
#include <string>
#include <stdio>
#include <ctype>
#include <stdio>
#include <stdlib>
#include <cmqc>
#include <cmqstrc>
#include <stdlib>
#include <stdio>
#else
#endif

#include <sys/time.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <cmqc.h>
#include <cmqstrc.h>
#include <stdlib.h>
#include <stdio.h>

#define _XOPEN_SOURCE 500

#include <printhex.h>
//#include <unsign.h>
#ifdef delete
#include <printASN2.h>
#include <readr.h>
#include <verifycertificate.h>
#endif

extern "C++"  int  readr( char * data, int length);
extern "C++"  char *  printASN(char *  inData, int lData, int inIndent);


// Overview
// This program gets MQ messages
// It requires as parameters QueueManageName ServerInputQueue
// with optional parameter the MQGETWAIT time in seconds.  If no messages are
// returned within this time the server ends.
/*
 It does the following
   Connects to
   Open the server queue
   Loop:
      MQGETt
   End:
  If the MQGET message buffer is too small it allocates a buffer big enough
  for the message.
  For the next message, if the message fits into the original buffer (4KB)
  it frees the big buffer.
	 */


#ifdef __cplusplus
	using namespace std;
#endif

int  main(int argc, char *argv[]){
	MQHOBJ serverHandle;
	MQOD serverOD = {MQOD_DEFAULT};
	MQLONG serverOptions=MQOO_INPUT_AS_Q_DEF + MQOO_FAIL_IF_QUIESCING
	//                     +MQOO_INQUIRE		
	                     +MQOO_SAVE_ALL_CONTEXT + MQOO_BROWSE
	;
	MQGMO mqgmo={MQGMO_DEFAULT};
    mqgmo.Options = MQGMO_FAIL_IF_QUIESCING;

	//long messageSize;
	MQLONG messageLength;
	MQMD2 mqmd = {MQMD_DEFAULT};    /* Message descriptor      */
	MQMD2 staticMQMD = {MQMD2_DEFAULT};    /* Message descriptor      */
	
	char * p4KBuffer; // normal buffer
	long   l4KBuffer; // size of this buffer
	char * pBuffer  ; // for doing the puts and gets
	long   lBuffer  ; //
	int lData;
	MQHCONN     hConn;
	MQLONG mqcc,mqrc;
	l4KBuffer  = 4096;
	p4KBuffer = (char *) malloc(l4KBuffer);
    pBuffer = p4KBuffer;
    lBuffer = l4KBuffer;
	int writeFile =0;
	int printRecord = 0;

    FILE  * hFile;
	hFile = fopen( "mqget.out", "wb" );
    int i;
	printf("Compiled %s %s.\n",__DATE__,__TIME__);
	#ifdef __cplusplus
	cout << setw(40) <<  "Compiled as c++\n";
	cout << setw(40) <<  "abc\n";
	#endif
	//printf("Compiled as c++\n");
	// #endif
	// printf("argc %i\n",argc);
    char * QNAME;
	if (argc < 3)
	{
		printf("format mqget QM QUEUE <-w> <-x> n");
		printf("Where -w writes a file, and -x prints the received data\n");
		return 8;
	}
	for (i = 3;i< argc;i++)
	{
		printf("127 %s\n",argv[i]);
		if (strcmp(argv[i],"-x") == 0) 
		{
		  printRecord = 1;
		  printf("printrecord set\n");
		}
		else
		if (strcmp(argv[i],"-X") == 0) 
		  printRecord = 1;
		else
		if (strcmp(argv[i],"-w") == 0) 
		  writeFile = 1;
		else
		if (strcmp(argv[i],"-W") == 0) 
		  writeFile = 1;
		
	}  

	if (writeFile > 0) 
	  hFile = fopen( "mqget.out", "wb" );

	
	QNAME = argv[2];
	MQCONN(argv[1], &hConn, &mqcc,&mqrc);
	printf ("MQ conn to %s cc %i rc %i %s\n",argv[1],mqcc,mqrc,MQRC_STR(mqrc));
	if (mqrc !=0) return 8;
   

	strncpy(serverOD.ObjectName,QNAME,sizeof(serverOD.ObjectName));
	MQOPEN(hConn,
			&serverOD,
			serverOptions,
			&serverHandle,
			&mqcc,
			&mqrc);
	switch (mqcc)
	{
		case MQCC_OK:
			break;
		default:;
			printf("Return code from MQOPEN to %s is cc %d rc %d,%s\n",
				serverOD.ObjectName,mqcc,mqrc,MQRC_STR(mqrc))	;
		return(mqrc);
	}

	mqgmo.Options   =  
				 MQGMO_FAIL_IF_QUIESCING + MQGMO_BROWSE_FIRST;
	
				

		memcpy(&mqmd,&staticMQMD,sizeof(MQMD)); // need to clear this every loop
		
		MQGET(hConn,
				serverHandle,
				&mqmd,
				&mqgmo,
				lBuffer,
				pBuffer,
				&messageLength,
				&mqcc,
				&mqrc);
		
		switch (mqrc )
		{
		case MQCC_OK:
		    lData = messageLength;
			//if (lData > 4096) lData = 4096;
			if (printRecord > 0)
			   printHex(stdout,pBuffer,lData);
			if (writeFile > 0) 
			    fwrite(pBuffer, 1, lData,hFile);
			//printf("========================\n");
			// printASN can return (char * ) 0;
		   
           	readr(pBuffer+104,lData-104); 
			printf("\n Print the encoded \n");
		    printASN(pBuffer+104,lData-104,1);

            // unsign(pBuffer,lData);	
			break;		

		default:
			printf("MQGET get cc %d rc %d %s\n",mqcc,mqrc,MQRC_STR(mqrc));
			return(8);
		}

}
