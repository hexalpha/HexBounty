package services
import("testing";"github.com/stretchr/testify/require")
func TestPhaseToolsChooseRemainingApprovedPhase(t *testing.T){
 phase,names:=phaseTools([]string{"lab_zap","lab_web","lab_nmap","lab_naabu"})
 require.Equal(t,"service_enumeration",phase);require.Equal(t,[]string{"lab_nmap","lab_naabu"},names)
 phase,names=phaseTools([]string{"lab_zap","lab_web"});require.Equal(t,"web_enumeration",phase);require.Equal(t,[]string{"lab_web"},names)
 phase,names=phaseTools([]string{"lab_zap"});require.Equal(t,"vulnerability_assessment",phase);require.Equal(t,[]string{"lab_zap"},names)
 _,names=phaseTools(nil);require.Empty(t,names)
}
