package ma.agentshield.workspace;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.regex.Pattern;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;

/** Presentation only: derive numeric slots from the already DLP-retained response. */
final class CalendarPresentation {
    private static final Pattern DAY = Pattern.compile("^- \\*\\*[^*]+ (\\d{2}/\\d{2}/\\d{4})\\*\\* : (libre (.+)|aucun créneau libre) \\(plage (\\d{2}:\\d{2})–(\\d{2}:\\d{2})\\)$");
    private static final Pattern SLOT = Pattern.compile("(\\d{2}:\\d{2})–(\\d{2}:\\d{2})");
    private static int minutes(String s) {
        int h=Integer.parseInt(s.substring(0,2)), m=Integer.parseInt(s.substring(3));
        if(h>24||m>59||(h==24&&m!=0)) throw new IllegalArgumentException();
        return h*60+m;
    }
    static ObjectNode parse(String text, ObjectMapper json) {
        if(!text.startsWith("**Disponibilités** · Agenda Google principal ·") || !text.contains("Créneaux calculés uniquement")) return null;
        var out=json.createObjectNode(); var days=out.putArray("days");
        try {
            String header=text.split("\\R",2)[0];
            int marker=header.lastIndexOf(" · fuseau : ");
            if(marker>=0) out.put("timezone",java.time.ZoneId.of(header.substring(marker+" · fuseau : ".length()).trim()).getId());
            for(String line:text.split("\\R")) {
                if(!line.startsWith("- **")) continue;
                var m=DAY.matcher(line); if(!m.matches()||days.size()>=62) return null;
                var date=LocalDate.parse(m.group(1),DateTimeFormatter.ofPattern("dd/MM/uuuu").withResolverStyle(java.time.format.ResolverStyle.STRICT));
                int start=minutes(m.group(4)), end=minutes(m.group(5)); if(end<=start) return null;
                var day=days.addObject(); day.put("date",date.toString()); day.put("start",start); day.put("end",end);
                var free=day.putArray("free"); int cursor=start;
                if(m.group(3)!=null) for(String slot:m.group(3).split(", ")) {
                    var s=SLOT.matcher(slot); if(!s.matches()) return null;
                    int a=minutes(s.group(1)), b=minutes(s.group(2)); if(a<cursor||b<=a||b>end) return null;
                    var f=free.addObject(); f.put("start",a); f.put("end",b); cursor=b;
                }
            }
        } catch(RuntimeException e) { return null; }
        return days.isEmpty()?null:out;
    }
}
