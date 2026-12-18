
// char * default_label;

gskrc = gsk_get_default_label ( hRing,&default_label);
if (gskrc == 0)
    printf("gsk_get_default_label %s\n",default_label);
else printf("gsk_get_default_label error %s\n",gsk_strerror(gskrc));

char ** pl = 0;
int countL = 0;
int whichRecords = 0;
printf("Get records with no private key (%i)\n",whichRecords);
gskrc = gsk_get_record_labels (hRing, 
        whichRecords, // those with public keys only
          //  1 for this with private key
        &countL,
        &pl);
if (gskrc != 0) 
{
    printf("gsk_get_record_labels%s\n",gsk_strerror(gskrc));
    return 8;
}

for (int j = 0; j<countL ;j++)
    {
        printf("Label %i,%s\n",j,*pl);
        pl++;
        }
    
printf("============\n");
