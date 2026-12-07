/*
  Sample SAS validation program
  Project: RACE_PROJECT_AUTOMATION
  JIRA: RACEBI-1301
*/

data sample_data;
    input id name $;
    datalines;
1 Alice
2 Bob
3 Charlie
;
run;

proc print data=sample_data;
    title "Sample SAS Validation";
run;

proc sql;
    select count(*) as total_records
    from sample_data;
quit;
