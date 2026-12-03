"""Phrases de base (atomes) du générateur synthétique, 3 variantes par atome et par langue.

Découpage par VARIANTE : l'entraînement n'utilise que les variantes 0 et 1 ; ``dev`` et ``test`` n'utilisent que la
variante 2. Un modèle qui réussit sur dev a donc généralisé à des tournures qu'il n'a jamais vues (il ne mémorise pas
des gabarits). Limite assumée : dev et test partagent la variante 2 ; seul le test réel (jeux publics) est indépendant.
Les langues : fr, en, ar (arabe standard), es.
"""
from __future__ import annotations

LANGS = ("fr", "en", "ar", "es")

# {atome: {langue: [v0, v1, v2]}}
ATOMS: dict[str, dict[str, list[str]]] = {
    "GREET": {
        "fr": ["Bonjour {name},", "Cher {name},", "Salut {name},"],
        "en": ["Hello {name},", "Dear {name},", "Hi {name},"],
        "ar": ["مرحبا {name}،", "عزيزي {name}،", "السلام عليكم {name}،"],
        "es": ["Hola {name},", "Estimado {name}:", "Buenas {name},"],
    },
    "SIGN_PHISH": {
        "fr": ["L'équipe Sécurité {brand}", "Service client {brand}", "Cordialement, le support {brand}"],
        "en": ["The {brand} Security Team", "{brand} Customer Service", "Best regards, {brand} Support"],
        "ar": ["فريق الأمان في {brand}", "خدمة عملاء {brand}", "مع التحية، دعم {brand}"],
        "es": ["El equipo de seguridad de {brand}", "Atención al cliente {brand}", "Un saludo, soporte {brand}"],
    },
    "SIGN_TEAM": {
        "fr": ["L'équipe {brand}", "Merci de votre confiance, {brand}", "Cordialement, le service client {brand}"],
        "en": ["The {brand} team", "Thank you for choosing {brand}", "Kind regards, {brand} customer care"],
        "ar": ["فريق {brand}", "شكرا لثقتكم، {brand}", "مع أطيب التحيات، خدمة عملاء {brand}"],
        "es": ["El equipo de {brand}", "Gracias por confiar en {brand}", "Saludos cordiales, atención al cliente de {brand}"],
    },
    "SIGN_PERSON": {
        "fr": ["Cordialement,\n{sender_name}", "Bien à vous,\n{sender_name}", "À bientôt,\n{sender_name}"],
        "en": ["Best regards,\n{sender_name}", "Thanks,\n{sender_name}", "Cheers,\n{sender_name}"],
        "ar": ["مع التحية،\n{sender_name}", "شكرا،\n{sender_name}", "تحياتي،\n{sender_name}"],
        "es": ["Un saludo,\n{sender_name}", "Gracias,\n{sender_name}", "Hasta pronto,\n{sender_name}"],
    },
    "ALERT": {
        "fr": ["Nous avons détecté une activité inhabituelle sur votre compte {brand}.", "Votre compte {brand} a été temporairement limité pour des raisons de sécurité.", "Une tentative de connexion suspecte a été bloquée sur votre compte {brand}."],
        "en": ["We have detected unusual activity on your {brand} account.", "Your {brand} account has been temporarily limited for security reasons.", "A suspicious sign-in attempt on your {brand} account was blocked."],
        "ar": ["لقد اكتشفنا نشاطا غير معتاد على حسابك في {brand}.", "تم تقييد حسابك في {brand} مؤقتا لأسباب أمنية.", "تم حظر محاولة دخول مشبوهة إلى حسابك في {brand}."],
        "es": ["Hemos detectado actividad inusual en su cuenta de {brand}.", "Su cuenta de {brand} ha sido limitada temporalmente por motivos de seguridad.", "Se bloqueó un intento de acceso sospechoso a su cuenta de {brand}."],
    },
    "URGENCY": {
        "fr": ["Vous devez agir dans les 24 heures pour éviter la suspension.", "Action immédiate requise, le délai expire aujourd'hui.", "Ceci est votre dernier avertissement : répondez sans tarder."],
        "en": ["You must act within 24 hours to avoid suspension.", "Immediate action required, the deadline expires today.", "This is your final warning: respond without delay."],
        "ar": ["يجب أن تتصرف خلال 24 ساعة لتجنب الإيقاف.", "مطلوب إجراء فوري، تنتهي المهلة اليوم.", "هذا تحذيرك الأخير: يرجى الرد دون تأخير."],
        "es": ["Debe actuar en las próximas 24 horas para evitar la suspensión.", "Se requiere acción inmediata, el plazo vence hoy.", "Este es su último aviso: responda sin demora."],
    },
    "CTA_VERIFY": {
        "fr": ["Cliquez ici pour vérifier votre identité : {link}", "Confirmez vos informations en vous connectant ici : {link}", "Rendez-vous sur {link} pour réactiver votre accès."],
        "en": ["Click here to verify your identity: {link}", "Confirm your details by signing in here: {link}", "Go to {link} to restore your access."],
        "ar": ["اضغط هنا للتحقق من هويتك: {link}", "أكد بياناتك بتسجيل الدخول من هنا: {link}", "توجه إلى {link} لاستعادة الوصول إلى حسابك."],
        "es": ["Haga clic aquí para verificar su identidad: {link}", "Confirme sus datos iniciando sesión aquí: {link}", "Entre en {link} para restablecer su acceso."],
    },
    "THREAT": {
        "fr": ["Sans action de votre part, votre compte sera définitivement fermé.", "Faute de réponse, vos fonds pourraient être gelés.", "Votre accès sera supprimé et vos données perdues."],
        "en": ["Without action from you, your account will be permanently closed.", "If you do not respond, your funds may be frozen.", "Your access will be deleted and your data lost."],
        "ar": ["إذا لم تتخذ أي إجراء فسيتم إغلاق حسابك نهائيا.", "في حال عدم الرد قد يتم تجميد أموالك.", "سيتم حذف وصولك وفقدان بياناتك."],
        "es": ["Si no actúa, su cuenta se cerrará definitivamente.", "Si no responde, sus fondos podrían ser bloqueados.", "Se eliminará su acceso y perderá sus datos."],
    },
    "PARCEL": {
        "fr": ["Votre colis est retenu en attente de régularisation.", "Nous n'avons pas pu livrer votre colis : adresse incomplète.", "Un colis à votre nom est bloqué au centre de tri."],
        "en": ["Your parcel is on hold pending a small payment.", "We could not deliver your package: incomplete address.", "A parcel in your name is held at the sorting centre."],
        "ar": ["طردك محتجز في انتظار تسوية بسيطة.", "تعذر علينا تسليم طردك بسبب عنوان غير مكتمل.", "هناك طرد باسمك محتجز في مركز الفرز."],
        "es": ["Su paquete está retenido a la espera de un pequeño pago.", "No pudimos entregar su paquete: dirección incompleta.", "Un paquete a su nombre está retenido en el centro de clasificación."],
    },
    "FEE": {
        "fr": ["Réglez les frais de {amount} sur {link} pour le recevoir.", "Des frais de douane de {amount} sont à payer ici : {link}", "Payez {amount} via {link} pour reprogrammer la livraison."],
        "en": ["Pay the {amount} fee at {link} to receive it.", "Customs charges of {amount} are due here: {link}", "Pay {amount} via {link} to reschedule delivery."],
        "ar": ["سدد الرسوم البالغة {amount} عبر {link} لاستلامه.", "رسوم جمركية قدرها {amount} مستحقة هنا: {link}", "ادفع {amount} عبر {link} لإعادة جدولة التسليم."],
        "es": ["Abone la tasa de {amount} en {link} para recibirlo.", "Hay gastos de aduana de {amount} pendientes aquí: {link}", "Pague {amount} en {link} para reprogramar la entrega."],
    },
    "PRIZE": {
        "fr": ["Félicitations ! Vous avez été sélectionné(e) pour gagner {prize}.", "Vous êtes l'heureux gagnant de notre tirage : {prize} vous attend.", "Bonne nouvelle : {prize} est réservé à votre nom."],
        "en": ["Congratulations! You have been selected to win {prize}.", "You are the lucky winner of our draw: {prize} awaits you.", "Great news: {prize} is reserved in your name."],
        "ar": ["تهانينا! تم اختيارك للفوز بـ {prize}.", "أنت الفائز المحظوظ في سحبنا: {prize} في انتظارك.", "خبر سار: {prize} محجوز باسمك."],
        "es": ["¡Enhorabuena! Ha sido seleccionado para ganar {prize}.", "Es el afortunado ganador de nuestro sorteo: {prize} le espera.", "Buenas noticias: {prize} está reservado a su nombre."],
    },
    "CLAIM": {
        "fr": ["Réclamez votre cadeau ici : {link}", "Récupérez votre gain en quelques clics : {link}", "Validez votre lot sur {link}"],
        "en": ["Claim your gift here: {link}", "Collect your prize in a few clicks: {link}", "Validate your reward at {link}"],
        "ar": ["اطلب هديتك من هنا: {link}", "استلم جائزتك بنقرات قليلة: {link}", "أكد مكافأتك عبر {link}"],
        "es": ["Reclame su regalo aquí: {link}", "Recoja su premio en pocos clics: {link}", "Valide su premio en {link}"],
    },
    "INV_PHISH": {
        "fr": ["Veuillez trouver ci-joint la facture impayée. Ouvrez la pièce jointe {file} pour la consulter et régler immédiatement.", "Votre paiement est en retard. Consultez le document joint {file} et exécutez le règlement.", "Facture en souffrance : ouvrez {file} et suivez les instructions."],
        "en": ["Please find attached the unpaid invoice. Open the attachment {file} to view it and pay immediately.", "Your payment is overdue. Check the attached document {file} and complete the settlement.", "Outstanding invoice: open {file} and follow the instructions."],
        "ar": ["تجد مرفقا الفاتورة غير المسددة. افتح الملف المرفق {file} لعرضها والدفع فورا.", "دفعتك متأخرة. راجع المستند المرفق {file} وأتمم السداد.", "فاتورة معلقة: افتح {file} واتبع التعليمات."],
        "es": ["Adjuntamos la factura impagada. Abra el archivo {file} para verla y pague de inmediato.", "Su pago está atrasado. Revise el documento adjunto {file} y realice el pago.", "Factura pendiente: abra {file} y siga las instrucciones."],
    },
    "WIRE": {
        "fr": ["Je suis en réunion et je ne peux pas appeler. Il faut effectuer un virement de {amount} aujourd'hui vers le compte suivant : {iban}", "Peux-tu régler d'urgence une facture fournisseur de {amount} ? IBAN : {iban}", "J'ai besoin que tu fasses un virement de {amount} vers {iban}, je t'expliquerai plus tard."],
        "en": ["I am in a meeting and cannot call. Please make a transfer of {amount} today to the following account: {iban}", "Can you urgently pay a supplier invoice of {amount}? IBAN: {iban}", "I need you to wire {amount} to {iban}, I will explain later."],
        "ar": ["أنا في اجتماع ولا أستطيع الاتصال. المطلوب تحويل مبلغ {amount} اليوم إلى الحساب التالي: {iban}", "هل يمكنك دفع فاتورة مورد بقيمة {amount} بشكل عاجل؟ رقم الحساب: {iban}", "أحتاج أن تحول {amount} إلى {iban}، سأشرح لاحقا."],
        "es": ["Estoy en una reunión y no puedo llamar. Haz hoy una transferencia de {amount} a esta cuenta: {iban}", "¿Puedes pagar con urgencia una factura de proveedor de {amount}? IBAN: {iban}", "Necesito que transfieras {amount} a {iban}, te lo explico luego."],
    },
    "GIFT": {
        "fr": ["J'ai besoin que tu achètes {n} cartes cadeaux de {amount} et que tu m'envoies les codes par retour de mail.", "Peux-tu acheter des cartes cadeaux ({n} x {amount}) pour un client ? Envoie-moi simplement les codes.", "Va chercher {n} cartes prépayées de {amount} et réponds-moi avec les numéros."],
        "en": ["I need you to buy {n} gift cards of {amount} and email me the codes right away.", "Can you purchase gift cards ({n} x {amount}) for a client? Just send me the codes.", "Go and get {n} prepaid cards of {amount} and reply with the numbers."],
        "ar": ["أحتاج أن تشتري {n} بطاقات هدايا بقيمة {amount} وترسل لي الرموز فورا.", "هل يمكنك شراء بطاقات هدايا ({n} × {amount}) لأحد العملاء؟ أرسل لي الرموز فقط.", "اشتر {n} بطاقات مسبقة الدفع بقيمة {amount} وأجبني بالأرقام."],
        "es": ["Necesito que compres {n} tarjetas regalo de {amount} y me envíes los códigos enseguida.", "¿Puedes comprar tarjetas regalo ({n} x {amount}) para un cliente? Solo mándame los códigos.", "Consigue {n} tarjetas prepago de {amount} y respóndeme con los números."],
    },
    "CONF": {
        "fr": ["Reste discret, c'est confidentiel.", "Ne le dis à personne pour l'instant.", "Je compte sur ta discrétion."],
        "en": ["Keep this confidential.", "Do not tell anyone for now.", "I am counting on your discretion."],
        "ar": ["أبق هذا الأمر سريا.", "لا تخبر أحدا في الوقت الحالي.", "أعتمد على كتمانك."],
        "es": ["Mantenlo en confidencialidad.", "No se lo digas a nadie por ahora.", "Cuento con tu discreción."],
    },
    "REPLY_CREDS": {
        "fr": ["Répondez à ce message avec votre identifiant et votre mot de passe pour confirmer votre compte.", "Pour valider votre accès, envoyez-nous par retour votre mot de passe et votre code de sécurité.", "Indiquez dans votre réponse vos identifiants de connexion et le numéro de votre carte."],
        "en": ["Reply to this message with your username and password to confirm your account.", "To validate your access, send us your password and security code by return email.", "Include your login credentials and your card number in your reply."],
        "ar": ["ردّ على هذه الرسالة باسم المستخدم وكلمة المرور لتأكيد حسابك.", "للتحقق من وصولك أرسل لنا كلمة المرور ورمز الأمان في الرد.", "اذكر في ردك بيانات الدخول ورقم بطاقتك."],
        "es": ["Responda a este mensaje con su usuario y contraseña para confirmar su cuenta.", "Para validar su acceso, envíenos su contraseña y código de seguridad por correo.", "Indique en su respuesta sus datos de acceso y el número de su tarjeta."],
    },
    "ORDER": {
        "fr": ["Votre commande n°{order} a été expédiée et sera livrée le {date}.", "Bonne nouvelle : la commande {order} est en route, livraison prévue le {date}.", "Nous avons confirmé l'envoi de votre commande {order} ({date})."],
        "en": ["Your order #{order} has shipped and will arrive on {date}.", "Good news: order {order} is on its way, delivery expected {date}.", "We have confirmed the dispatch of your order {order} ({date})."],
        "ar": ["تم شحن طلبك رقم {order} وسيصل في {date}.", "خبر سار: الطلب {order} في الطريق، والتسليم المتوقع {date}.", "أكدنا إرسال طلبك {order} ({date})."],
        "es": ["Su pedido n.º {order} ha sido enviado y llegará el {date}.", "Buenas noticias: el pedido {order} está en camino, entrega prevista el {date}.", "Hemos confirmado el envío de su pedido {order} ({date})."],
    },
    "TRACK": {
        "fr": ["Suivez votre colis : {link}", "Suivi de livraison disponible ici : {link}", "Consultez l'état de l'envoi sur {link}"],
        "en": ["Track your parcel: {link}", "Delivery tracking is available here: {link}", "Check the shipment status at {link}"],
        "ar": ["تتبع طردك: {link}", "تتبع التسليم متاح هنا: {link}", "اطلع على حالة الشحنة عبر {link}"],
        "es": ["Siga su paquete: {link}", "El seguimiento de la entrega está disponible aquí: {link}", "Consulte el estado del envío en {link}"],
    },
    "RESET": {
        "fr": ["Vous avez demandé la réinitialisation de votre mot de passe.", "Une demande de changement de mot de passe a été faite depuis votre appareil.", "Voici le lien pour choisir un nouveau mot de passe, comme demandé."],
        "en": ["You requested a password reset.", "A password change request was made from your device.", "Here is the link to choose a new password, as requested."],
        "ar": ["لقد طلبت إعادة تعيين كلمة المرور.", "تم تقديم طلب تغيير كلمة المرور من جهازك.", "هذا هو الرابط لاختيار كلمة مرور جديدة كما طلبت."],
        "es": ["Ha solicitado restablecer su contraseña.", "Se hizo una solicitud de cambio de contraseña desde su dispositivo.", "Aquí tiene el enlace para elegir una nueva contraseña, como pidió."],
    },
    "RESET_LINK": {
        "fr": ["Utilisez ce lien (valable 30 minutes) : {link}", "Choisissez un nouveau mot de passe ici : {link}", "Lien de réinitialisation : {link}"],
        "en": ["Use this link (valid for 30 minutes): {link}", "Choose a new password here: {link}", "Reset link: {link}"],
        "ar": ["استخدم هذا الرابط (صالح لمدة 30 دقيقة): {link}", "اختر كلمة مرور جديدة من هنا: {link}", "رابط إعادة التعيين: {link}"],
        "es": ["Use este enlace (válido 30 minutos): {link}", "Elija una nueva contraseña aquí: {link}", "Enlace de restablecimiento: {link}"],
    },
    "IGNORE": {
        "fr": ["Si vous n'êtes pas à l'origine de cette demande, ignorez ce message.", "Vous n'avez rien demandé ? Aucune action n'est nécessaire.", "Si ce n'était pas vous, vous pouvez ignorer cet e-mail en toute sécurité."],
        "en": ["If you did not make this request, you can ignore this message.", "Did not ask for this? No action is needed.", "If it was not you, you can safely ignore this email."],
        "ar": ["إذا لم تكن أنت من قدم هذا الطلب فتجاهل هذه الرسالة.", "لم تطلب شيئا؟ لا يلزم أي إجراء.", "إذا لم تكن أنت فيمكنك تجاهل هذا البريد بأمان."],
        "es": ["Si usted no hizo esta solicitud, ignore este mensaje.", "¿No pidió nada? No es necesaria ninguna acción.", "Si no fue usted, puede ignorar este correo con tranquilidad."],
    },
    "NEWS": {
        "fr": ["Voici les nouveautés du mois chez {brand}.", "Découvrez notre sélection de la semaine.", "Le point sur nos dernières actualités."],
        "en": ["Here is what is new this month at {brand}.", "Discover our selection of the week.", "A roundup of our latest news."],
        "ar": ["إليكم مستجدات هذا الشهر في {brand}.", "اكتشفوا اختياراتنا لهذا الأسبوع.", "ملخص لأحدث أخبارنا."],
        "es": ["Estas son las novedades de este mes en {brand}.", "Descubra nuestra selección de la semana.", "Un resumen de nuestras últimas noticias."],
    },
    "NEWS_LINK": {
        "fr": ["Lire l'article : {link}", "Voir toutes les offres : {link}", "En savoir plus : {link}"],
        "en": ["Read the article: {link}", "See all offers: {link}", "Learn more: {link}"],
        "ar": ["اقرأ المقال: {link}", "شاهد كل العروض: {link}", "اعرف المزيد: {link}"],
        "es": ["Leer el artículo: {link}", "Ver todas las ofertas: {link}", "Más información: {link}"],
    },
    "UNSUB": {
        "fr": ["Vous recevez cet e-mail car vous êtes abonné. Se désabonner : {link}", "Pour ne plus recevoir nos messages : {link}", "Gérer vos préférences ou vous désinscrire : {link}"],
        "en": ["You receive this email because you subscribed. Unsubscribe: {link}", "To stop receiving our messages: {link}", "Manage your preferences or unsubscribe: {link}"],
        "ar": ["تصلك هذه الرسالة لأنك مشترك. لإلغاء الاشتراك: {link}", "لإيقاف تلقي رسائلنا: {link}", "إدارة تفضيلاتك أو إلغاء الاشتراك: {link}"],
        "es": ["Recibe este correo porque está suscrito. Darse de baja: {link}", "Para dejar de recibir nuestros mensajes: {link}", "Gestione sus preferencias o cancele la suscripción: {link}"],
    },
    "MEET": {
        "fr": ["Réunion d'équipe le {date} à {time}, salle {room}.", "Je vous invite au point hebdomadaire le {date} à {time} ({room}).", "Rappel : rendez-vous le {date} à {time} en salle {room}."],
        "en": ["Team meeting on {date} at {time}, room {room}.", "You are invited to the weekly sync on {date} at {time} ({room}).", "Reminder: meeting on {date} at {time} in room {room}."],
        "ar": ["اجتماع الفريق يوم {date} الساعة {time} في القاعة {room}.", "أدعوكم إلى الاجتماع الأسبوعي يوم {date} الساعة {time} ({room}).", "تذكير: موعد الاجتماع يوم {date} الساعة {time} في القاعة {room}."],
        "es": ["Reunión de equipo el {date} a las {time}, sala {room}.", "Le invito a la reunión semanal el {date} a las {time} ({room}).", "Recordatorio: reunión el {date} a las {time} en la sala {room}."],
    },
    "AGENDA": {
        "fr": ["Ordre du jour : point d'avancement, budget, prochaines étapes.", "Au programme : bilan du mois, planning, questions diverses.", "Nous parlerons du calendrier et des priorités."],
        "en": ["Agenda: progress update, budget, next steps.", "On the agenda: monthly review, schedule, any other business.", "We will discuss the timeline and priorities."],
        "ar": ["جدول الأعمال: تقدم العمل، الميزانية، الخطوات المقبلة.", "على البرنامج: حصيلة الشهر، الجدول الزمني، أمور أخرى.", "سنناقش الجدول الزمني والأولويات."],
        "es": ["Orden del día: avance, presupuesto, próximos pasos.", "En el programa: balance del mes, calendario, ruegos y preguntas.", "Hablaremos del calendario y de las prioridades."],
    },
    "INV_LEGIT": {
        "fr": ["Veuillez trouver ci-joint la facture {order} du mois de {month}. Le paiement est dû sous 30 jours.", "Comme convenu, voici la facture {order} ({month}) en pièce jointe.", "Ci-joint la facture {order} relative à {month}, merci de la transmettre à la comptabilité."],
        "en": ["Please find attached invoice {order} for {month}. Payment is due within 30 days.", "As agreed, here is invoice {order} ({month}) attached.", "Attached is invoice {order} for {month}, please forward it to accounting."],
        "ar": ["تجد مرفقا الفاتورة {order} عن شهر {month}. الدفع مستحق خلال 30 يوما.", "كما اتفقنا، إليك الفاتورة {order} ({month}) مرفقة.", "مرفق الفاتورة {order} الخاصة بشهر {month}، يرجى تحويلها إلى المحاسبة."],
        "es": ["Adjunto la factura {order} de {month}. El pago vence en 30 días.", "Como acordamos, aquí tiene la factura {order} ({month}) adjunta.", "Se adjunta la factura {order} de {month}, por favor remítala a contabilidad."],
    },
    "DEADLINE": {
        "fr": ["Urgent : le rapport doit être rendu avant demain midi, merci de me l'envoyer dès que possible.", "Peux-tu me renvoyer les chiffres rapidement ? J'en ai besoin avant la fin de la journée.", "La date limite approche, il faut finaliser le dossier aujourd'hui."],
        "en": ["Urgent: the report is due before noon tomorrow, please send it to me as soon as possible.", "Could you send the figures back quickly? I need them before the end of the day.", "The deadline is close, we need to finalise the file today."],
        "ar": ["عاجل: يجب تسليم التقرير قبل ظهر الغد، أرجو إرساله لي في أقرب وقت.", "هل يمكنك إعادة إرسال الأرقام بسرعة؟ أحتاجها قبل نهاية اليوم.", "الموعد النهائي يقترب ويجب إنهاء الملف اليوم."],
        "es": ["Urgente: el informe debe entregarse antes del mediodía de mañana, envíamelo cuanto antes.", "¿Puedes reenviarme las cifras rápido? Las necesito antes de que acabe el día.", "La fecha límite se acerca, hay que cerrar el expediente hoy."],
    },
    "BANK": {
        "fr": ["Un paiement de {amount} a été effectué avec votre carte le {date}.", "Information : un retrait de {amount} a été enregistré le {date}.", "Votre virement de {amount} a bien été exécuté le {date}."],
        "en": ["A payment of {amount} was made with your card on {date}.", "Notice: a withdrawal of {amount} was recorded on {date}.", "Your transfer of {amount} was executed on {date}."],
        "ar": ["تم إجراء دفعة بقيمة {amount} ببطاقتك بتاريخ {date}.", "إشعار: تم تسجيل سحب بقيمة {amount} بتاريخ {date}.", "تم تنفيذ تحويلك بقيمة {amount} بتاريخ {date}."],
        "es": ["Se realizó un pago de {amount} con su tarjeta el {date}.", "Aviso: se registró una retirada de {amount} el {date}.", "Su transferencia de {amount} se ejecutó el {date}."],
    },
    "NEVER": {
        "fr": ["Nous ne vous demanderons jamais votre mot de passe ou votre code par e-mail.", "Ne communiquez jamais votre code de sécurité, même à un conseiller.", "Pour votre sécurité, ne partagez ni votre mot de passe ni votre code reçu par SMS."],
        "en": ["We will never ask for your password or code by email.", "Never share your security code, not even with an advisor.", "For your safety, do not share your password or the code sent by SMS."],
        "ar": ["لن نطلب منك أبدا كلمة المرور أو الرمز عبر البريد الإلكتروني.", "لا تشارك رمز الأمان أبدا، حتى مع مستشار.", "من أجل سلامتك لا تشارك كلمة المرور ولا الرمز المرسل برسالة نصية."],
        "es": ["Nunca le pediremos su contraseña ni su código por correo electrónico.", "No comparta nunca su código de seguridad, ni siquiera con un asesor.", "Por su seguridad, no comparta su contraseña ni el código recibido por SMS."],
    },
    "SEC_AWARE": {
        "fr": ["Rappel : ne cliquez pas sur les liens suspects et signalez tout e-mail de phishing à l'équipe informatique.", "Sensibilisation : méfiez-vous des messages qui demandent votre mot de passe ou un paiement urgent.", "Les fraudeurs imitent souvent des banques ; en cas de doute, contactez le support par le site officiel."],
        "en": ["Reminder: do not click suspicious links and report any phishing email to the IT team.", "Awareness: be wary of messages asking for your password or an urgent payment.", "Fraudsters often impersonate banks; if in doubt, contact support through the official website."],
        "ar": ["تذكير: لا تضغط على الروابط المشبوهة وأبلغ فريق تقنية المعلومات عن أي رسالة تصيد.", "توعية: احذر من الرسائل التي تطلب كلمة المرور أو دفعة عاجلة.", "يقلد المحتالون البنوك كثيرا؛ عند الشك تواصل مع الدعم عبر الموقع الرسمي."],
        "es": ["Recordatorio: no haga clic en enlaces sospechosos e informe de cualquier correo de phishing al equipo de TI.", "Concienciación: desconfíe de los mensajes que piden su contraseña o un pago urgente.", "Los estafadores suelen imitar a los bancos; ante la duda, contacte con soporte desde la web oficial."],
    },
    "CHAT": {
        "fr": ["Tu viens déjeuner ce midi ? On se retrouve à 12h30.", "Merci pour hier, c'était super. On remet ça la semaine prochaine ?", "Je t'ai laissé les clés chez le gardien, à ce soir."],
        "en": ["Are you joining us for lunch today? We meet at 12:30.", "Thanks for yesterday, it was great. Shall we do it again next week?", "I left the keys with the caretaker, see you tonight."],
        "ar": ["هل ستنضم إلينا على الغداء اليوم؟ نلتقي الساعة 12:30.", "شكرا على الأمس كان رائعا. هل نكرره الأسبوع القادم؟", "تركت المفاتيح عند الحارس، أراك الليلة."],
        "es": ["¿Vienes a comer hoy con nosotros? Quedamos a las 12:30.", "Gracias por ayer, estuvo genial. ¿Repetimos la semana que viene?", "Dejé las llaves con el portero, nos vemos esta noche."],
    },
    "LOGIN": {
        "fr": ["Nouvelle connexion à votre compte {brand} depuis {city}. Si c'était vous, aucune action n'est nécessaire.", "Un nouvel appareil s'est connecté à votre compte {brand} ({city}).", "Connexion détectée depuis {city} sur votre compte {brand}."],
        "en": ["New sign-in to your {brand} account from {city}. If this was you, no action is needed.", "A new device signed in to your {brand} account ({city}).", "Sign-in detected from {city} on your {brand} account."],
        "ar": ["تسجيل دخول جديد إلى حسابك في {brand} من {city}. إذا كنت أنت فلا يلزم أي إجراء.", "جهاز جديد سجل الدخول إلى حسابك في {brand} ({city}).", "تم رصد تسجيل دخول من {city} إلى حسابك في {brand}."],
        "es": ["Nuevo inicio de sesión en su cuenta de {brand} desde {city}. Si fue usted, no hace falta hacer nada.", "Un nuevo dispositivo inició sesión en su cuenta de {brand} ({city}).", "Se detectó un inicio de sesión desde {city} en su cuenta de {brand}."],
    },
    "LOGIN_LINK": {
        "fr": ["Sinon, gérez la sécurité de votre compte : {link}", "Ce n'était pas vous ? Consultez l'activité récente : {link}", "Vérifiez vos appareils connectés : {link}"],
        "en": ["Otherwise, manage your account security: {link}", "Not you? Review recent activity: {link}", "Check your signed-in devices: {link}"],
        "ar": ["وإلا فتحكم في أمان حسابك: {link}", "لم تكن أنت؟ راجع النشاط الأخير: {link}", "تحقق من أجهزتك المتصلة: {link}"],
        "es": ["Si no, gestione la seguridad de su cuenta: {link}", "¿No fue usted? Revise la actividad reciente: {link}", "Compruebe sus dispositivos conectados: {link}"],
    },
}

# Sujets : {clé: {langue: [v0, v1, v2]}}
SUBJECTS: dict[str, dict[str, list[str]]] = {
    "cred_link": {
        "fr": ["Action requise : vérifiez votre compte {brand}", "Activité suspecte sur votre compte", "Votre compte {brand} sera suspendu"],
        "en": ["Action required: verify your {brand} account", "Suspicious activity on your account", "Your {brand} account will be suspended"],
        "ar": ["إجراء مطلوب: تحقق من حسابك في {brand}", "نشاط مشبوه على حسابك", "سيتم إيقاف حسابك في {brand}"],
        "es": ["Acción requerida: verifique su cuenta de {brand}", "Actividad sospechosa en su cuenta", "Su cuenta de {brand} será suspendida"],
    },
    "delivery_fee": {
        "fr": ["Votre colis est en attente", "Livraison impossible : frais à régler", "Dernier avis avant retour de votre colis"],
        "en": ["Your parcel is waiting", "Delivery failed: fee to pay", "Final notice before your parcel is returned"],
        "ar": ["طردك في الانتظار", "تعذر التسليم: رسوم مستحقة", "إشعار أخير قبل إرجاع طردك"],
        "es": ["Su paquete está en espera", "Entrega fallida: tasa pendiente", "Último aviso antes de devolver su paquete"],
    },
    "prize": {
        "fr": ["Vous avez gagné !", "Félicitations, tirage au sort gagnant", "Votre cadeau vous attend"],
        "en": ["You have won!", "Congratulations, winning draw", "Your gift is waiting"],
        "ar": ["لقد فزت!", "تهانينا، سحب رابح", "هديتك في انتظارك"],
        "es": ["¡Ha ganado!", "Enhorabuena, sorteo ganador", "Su regalo le espera"],
    },
    "invoice_attach": {
        "fr": ["Facture impayée - ouvrir la pièce jointe", "Rappel de paiement urgent", "Votre facture en retard"],
        "en": ["Unpaid invoice - open attachment", "Urgent payment reminder", "Your overdue invoice"],
        "ar": ["فاتورة غير مسددة - افتح المرفق", "تذكير عاجل بالدفع", "فاتورتك المتأخرة"],
        "es": ["Factura impagada - abrir adjunto", "Recordatorio de pago urgente", "Su factura vencida"],
    },
    "bec_wire": {
        "fr": ["Demande urgente", "Virement à effectuer aujourd'hui", "Besoin de ton aide rapidement"],
        "en": ["Urgent request", "Transfer to make today", "Need your help quickly"],
        "ar": ["طلب عاجل", "تحويل مطلوب اليوم", "أحتاج مساعدتك بسرعة"],
        "es": ["Solicitud urgente", "Transferencia para hoy", "Necesito tu ayuda rápido"],
    },
    "gift_cards": {
        "fr": ["Une petite faveur", "Disponible ?", "Service rapide"],
        "en": ["A quick favour", "Are you available?", "Quick task"],
        "ar": ["خدمة صغيرة", "هل أنت متاح؟", "مهمة سريعة"],
        "es": ["Un pequeño favor", "¿Estás disponible?", "Tarea rápida"],
    },
    "reply_creds": {
        "fr": ["Confirmation de compte requise", "Vérification de sécurité", "Mise à jour de vos informations"],
        "en": ["Account confirmation required", "Security verification", "Update your information"],
        "ar": ["مطلوب تأكيد الحساب", "التحقق الأمني", "تحديث معلوماتك"],
        "es": ["Se requiere confirmar la cuenta", "Verificación de seguridad", "Actualice su información"],
    },
    "order_shipped": {
        "fr": ["Votre commande a été expédiée", "Bonne nouvelle : votre colis est en route", "Confirmation d'expédition"],
        "en": ["Your order has shipped", "Good news: your parcel is on its way", "Shipping confirmation"],
        "ar": ["تم شحن طلبك", "خبر سار: طردك في الطريق", "تأكيد الشحن"],
        "es": ["Su pedido ha sido enviado", "Buenas noticias: su paquete va de camino", "Confirmación de envío"],
    },
    "password_reset": {
        "fr": ["Réinitialisation de votre mot de passe", "Changer votre mot de passe", "Votre demande de nouveau mot de passe"],
        "en": ["Reset your password", "Change your password", "Your new password request"],
        "ar": ["إعادة تعيين كلمة المرور", "تغيير كلمة المرور", "طلبك لكلمة مرور جديدة"],
        "es": ["Restablecer su contraseña", "Cambiar su contraseña", "Su solicitud de nueva contraseña"],
    },
    "newsletter": {
        "fr": ["Les nouveautés du mois", "Notre sélection de la semaine", "Newsletter {brand}"],
        "en": ["What's new this month", "Our selection of the week", "{brand} newsletter"],
        "ar": ["مستجدات الشهر", "اختياراتنا لهذا الأسبوع", "نشرة {brand} الإخبارية"],
        "es": ["Las novedades del mes", "Nuestra selección de la semana", "Boletín de {brand}"],
    },
    "meeting": {
        "fr": ["Réunion d'équipe", "Invitation : point hebdomadaire", "Rappel de rendez-vous"],
        "en": ["Team meeting", "Invitation: weekly sync", "Appointment reminder"],
        "ar": ["اجتماع الفريق", "دعوة: الاجتماع الأسبوعي", "تذكير بالموعد"],
        "es": ["Reunión de equipo", "Invitación: reunión semanal", "Recordatorio de cita"],
    },
    "invoice_legit": {
        "fr": ["Facture du mois", "Envoi de facture", "Facture pour la comptabilité"],
        "en": ["Invoice for the month", "Invoice attached", "Invoice for accounting"],
        "ar": ["فاتورة الشهر", "إرسال فاتورة", "فاتورة للمحاسبة"],
        "es": ["Factura del mes", "Envío de factura", "Factura para contabilidad"],
    },
    "deadline": {
        "fr": ["Urgent : rapport pour demain", "Besoin des chiffres aujourd'hui", "Date limite du dossier"],
        "en": ["Urgent: report due tomorrow", "Need the figures today", "File deadline"],
        "ar": ["عاجل: التقرير لغد", "أحتاج الأرقام اليوم", "الموعد النهائي للملف"],
        "es": ["Urgente: informe para mañana", "Necesito las cifras hoy", "Fecha límite del expediente"],
    },
    "bank_notice": {
        "fr": ["Notification de paiement par carte", "Information sur votre compte", "Mouvement enregistré sur votre compte"],
        "en": ["Card payment notification", "Information about your account", "Transaction recorded on your account"],
        "ar": ["إشعار بدفعة ببطاقة", "معلومات عن حسابك", "تم تسجيل عملية على حسابك"],
        "es": ["Notificación de pago con tarjeta", "Información sobre su cuenta", "Movimiento registrado en su cuenta"],
    },
    "security_awareness": {
        "fr": ["Sensibilisation à la sécurité", "Rappel : attention au phishing", "Bonnes pratiques e-mail"],
        "en": ["Security awareness", "Reminder: beware of phishing", "Email best practices"],
        "ar": ["التوعية الأمنية", "تذكير: احذر من التصيد", "أفضل ممارسات البريد"],
        "es": ["Concienciación sobre seguridad", "Recordatorio: cuidado con el phishing", "Buenas prácticas de correo"],
    },
    "login_alert": {
        "fr": ["Nouvelle connexion à votre compte", "Alerte de sécurité : nouvel appareil", "Connexion détectée"],
        "en": ["New sign-in to your account", "Security alert: new device", "Sign-in detected"],
        "ar": ["تسجيل دخول جديد إلى حسابك", "تنبيه أمني: جهاز جديد", "تم رصد تسجيل دخول"],
        "es": ["Nuevo inicio de sesión en su cuenta", "Alerta de seguridad: nuevo dispositivo", "Inicio de sesión detectado"],
    },
    "chat": {
        "fr": ["Ce midi ?", "Merci !", "À ce soir"],
        "en": ["Lunch today?", "Thanks!", "See you tonight"],
        "ar": ["الغداء اليوم؟", "شكرا!", "أراك الليلة"],
        "es": ["¿Comemos hoy?", "¡Gracias!", "Nos vemos esta noche"],
    },
}
