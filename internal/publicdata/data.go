package publicdata

type Article struct {
	Title, Slug, Category, Excerpt, Author, Date, ReadingTime, Image string
}

type Author struct {
	Name, Username, Title, Institution, Bio, Image string
}

type ResearchPaper struct {
	Title, Slug, Author, Abstract, Category, Date, Image string
}

type Topic struct {
	Name, Slug, Description, Image string
}

type Discussion struct {
	Title, Category, Author, Replies, Updated string
}

func Articles() []Article {
	return []Article{
		{Title: "ডিজিটাল যুগে ব্যক্তিগত গোপনীয়তা ও নাগরিক অধিকার", Slug: "digital-privacy-citizen-rights", Category: "ডিজিটাল আইন", Excerpt: "ডিজিটাল প্রযুক্তির বিস্তারের সঙ্গে ব্যক্তিগত তথ্য, নাগরিক স্বাধীনতা এবং রাষ্ট্রীয় নজরদারির আইনি সীমা নিয়ে নতুন প্রশ্ন তৈরি হচ্ছে।", Author: "নাদিয়া রহমান", Date: "২৭ ডিসেম্বর ২০২৬", ReadingTime: "৮ মিনিট", Image: "/static/images/digital-rights.svg"},
		{Title: "অনলাইন কনটেন্ট নিয়ন্ত্রণ, মতপ্রকাশের স্বাধীনতা ও ন্যায়বিচার", Slug: "online-content-and-free-expression", Category: "ডিজিটাল অধিকার", Excerpt: "অনলাইন কনটেন্ট নিয়ন্ত্রণের আইনগত সীমা এবং মতপ্রকাশের স্বাধীনতার ভারসাম্য।", Author: "আরিফ হাসান", Date: "২৫ ডিসেম্বর ২০২৬", ReadingTime: "৭ মিনিট", Image: "/static/images/evidence.svg"},
		{Title: "জলবায়ু পরিবর্তন ও করপোরেট দায়বদ্ধতা", Slug: "climate-change-corporate-accountability", Category: "পরিবেশ আইন", Excerpt: "পরিবেশগত ক্ষতি ও করপোরেট সিদ্ধান্তের দায়বদ্ধতার সাম্প্রতিক প্রশ্ন।", Author: "তানভীর আহমেদ", Date: "২৪ ডিসেম্বর ২০২৬", ReadingTime: "৬ মিনিট", Image: "/static/images/climate.svg"},
		{Title: "বায়োমেট্রিক তথ্যের সুরক্ষা ও গোপনীয়তার অধিকার", Slug: "biometric-data-protection", Category: "ব্যক্তিগত গোপনীয়তা", Excerpt: "বায়োমেট্রিক তথ্য সংগ্রহ, সংরক্ষণ ও ব্যবহারের আইনি প্রেক্ষিত।", Author: "সামিয়া ইসলাম", Date: "২২ ডিসেম্বর ২০২৬", ReadingTime: "৯ মিনিট", Image: "/static/images/ai-law.svg"},
		{Title: "জরুরি ক্ষমতা ও সাংবিধানিক সুরক্ষাব্যবস্থা", Slug: "emergency-powers-constitutional-protection", Category: "সাংবিধানিক আইন", Excerpt: "জরুরি ক্ষমতা প্রয়োগের সীমা এবং মৌলিক সুরক্ষার সাংবিধানিক ব্যাখ্যা।", Author: "মাহমুদুল করিম", Date: "২০ ডিসেম্বর ২০২৬", ReadingTime: "১০ মিনিট", Image: "/static/images/constitution.svg"},
		{Title: "ডিজিটাল নাগরিকত্ব ও মানবাধিকারের নতুন চ্যালেঞ্জ", Slug: "digital-citizenship-human-rights", Category: "মানবাধিকার", Excerpt: "ডিজিটাল নাগরিকত্বের প্রসঙ্গে সমতা, অন্তর্ভুক্তি ও মানবাধিকারের সমস্যা।", Author: "নাদিয়া রহমান", Date: "১৮ ডিসেম্বর ২০২৬", ReadingTime: "৮ মিনিট", Image: "/static/images/digital-rights.svg"},
	}
}

func Authors() []Author {
	return []Author{
		{Name: "নাদিয়া রহমান", Username: "nadia-rahman", Title: "গবেষক ও আইনব্যবহার বিশেষজ্ঞ", Institution: "প্রাতিষ্ঠানিক তথ্য প্রদান হয়নি", Bio: "ডিজিটাল অধিকার ও গোপনীয়তা নিয়ে লেখালেখি করেন।", Image: "/static/images/author-nadia.svg"},
		{Name: "আরিফ হাসান", Username: "arif-hasan", Title: "সংবিধান ও নীতি গবেষক", Institution: "প্রাতিষ্ঠানিক তথ্য প্রদান হয়নি", Bio: "সাংবিধানিক আইন এবং জননীতি নিয়ে গবেষণা করেন।", Image: "/static/images/author-arif.svg"},
		{Name: "সামিয়া ইসলাম", Username: "samia-islam", Title: "প্রযুক্তি আইন গবেষক", Institution: "প্রাতিষ্ঠানিক তথ্য প্রদান হয়নি", Bio: "ডিজিটাল প্রমাণ, সাইবার নিরাপত্তা ও তথ্য সুরক্ষা নিয়ে লেখেন।", Image: "/static/images/author-samia.svg"},
		{Name: "তানভীর আহমেদ", Username: "tanvir-ahmed", Title: "পরিবেশনীতি গবেষক", Institution: "প্রাতিষ্ঠানিক তথ্য প্রদান হয়নি", Bio: "পরিবেশ আইন ও জলবায়ু ন্যায়বিচার নিয়ে লেখেন।", Image: "/static/images/author-tanvir.svg"},
	}
}

func Research() []ResearchPaper {
	return []ResearchPaper{
		{Title: "ডিজিটাল তথ্য সুরক্ষা কাঠামোর একটি প্রাথমিক আলোচনা", Slug: "digital-data-protection-framework", Author: "সামিয়া ইসলাম", Abstract: "তথ্য সুরক্ষার নীতিমালা ও বাস্তবায়ন চ্যালেঞ্জ সম্পর্কে প্রদর্শনী গবেষণাপত্র।", Category: "ডিজিটাল আইন", Date: "২০২৬", Image: "/static/images/ai-law.svg"},
		{Title: "জলবায়ু ন্যায়বিচার ও পরিবেশগত দায়বদ্ধতা", Slug: "climate-justice-environmental-accountability", Author: "তানভীর আহমেদ", Abstract: "পরিবেশগত ন্যায়বিচারের ধারণা ও সরকারি ও বেসরকারি দায়িত্ব সম্পর্কে গবেষণামূলক পর্যালোচনা।", Category: "পরিবেশ আইন", Date: "২০২৬", Image: "/static/images/climate.svg"},
		{Title: "ডিজিটাল প্রমাণের গ্রহণযোগ্যতা: কাঠামোগত অনুসন্ধান", Slug: "acceptability-of-digital-evidence", Author: "নাদিয়া রহমান", Abstract: "ডিজিটাল প্রমাণের যাচাই ও গ্রহণযোগ্যতা নিয়ে প্রদর্শনী একাডেমিক নোট।", Category: "বিচারব্যবস্থা", Date: "২০২৬", Image: "/static/images/evidence.svg"},
	}
}

func Topics() []Topic {
	names := []string{"আইন ও বিচারব্যবস্থা", "সংবিধান ও রাষ্ট্র", "মানবাধিকার", "আন্তর্জাতিক আইন", "ফৌজদারি আইন", "দেওয়ানি আইন", "পরিবেশ আইন", "ডিজিটাল আইন", "কৃত্রিম বুদ্ধিমত্তা ও প্রযুক্তি", "অর্থনীতি ও সমাজ", "রাজনীতি ও শাসনব্যবস্থা", "শিক্ষা ও গবেষণা"}
	topics := make([]Topic, 0, len(names))
	images := []string{"constitution.svg", "constitution.svg", "digital-rights.svg", "evidence.svg", "constitution.svg", "evidence.svg", "climate.svg", "ai-law.svg", "ai-law.svg", "digital-rights.svg", "constitution.svg", "evidence.svg"}
	for i, name := range names {
		slug := []string{"law-justice", "constitution-state", "human-rights", "international-law", "criminal-law", "civil-law", "environment-law", "digital-law", "ai-technology", "economy-society", "politics-governance", "education-research"}[i]
		topics = append(topics, Topic{Name: name, Slug: slug, Description: name + " সম্পর্কিত প্রবন্ধ, গবেষণা ও বিশ্লেষণ।", Image: "/static/images/" + images[i]})
	}
	return topics
}

func Discussions() []Discussion {
	return []Discussion{
		{Title: "ডিজিটাল তথ্য সুরক্ষা নিয়ে পাঠকদের প্রশ্ন", Category: "ডিজিটাল আইন", Author: "প্রদর্শনী পাঠক", Replies: "১২", Updated: "আজ"},
		{Title: "পরিবেশ আদালতের কার্যকারিতা কেমন হওয়া উচিত?", Category: "পরিবেশ আইন", Author: "প্রদর্শনী সদস্য", Replies: "৮", Updated: "গতকাল"},
		{Title: "শিক্ষা প্রতিষ্ঠানে মানবাধিকার শিক্ষা", Category: "শিক্ষা", Author: "প্রদর্শনী সদস্য", Replies: "৫", Updated: "৩ দিন আগে"},
	}
}
