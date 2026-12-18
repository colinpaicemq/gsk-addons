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


#pragma csect (CODE,"SERVER")
#pragma csect (STATIC,"SERVERS")

#define _XOPEN_SOURCE_EXTENDED 1
#undef _ALL_SOURCE
#include <stddef.h>

#include <sys/time.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdlib.h>
#include <stdio.h>
#define _XOPEN_SOURCE 500
#include <gskcms.h>
#include <gsktypes.h>

#include <printhex.h>
//#include <unsign.h>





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

 gsk_handle he ;
void yyy(gsk_handle h2)
{
	printHex(stdout,h2,4);
	printHex(stdout,he,4);
}
int  main(){
   gsk_handle h = 17;
   he = 7;
   yyy(h2)

}
